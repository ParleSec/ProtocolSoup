package conformance

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveProvenancePrefersGitHubSHA(t *testing.T) {
	root := initGitRepo(t)
	getenv := func(key string) string {
		if key == "GITHUB_SHA" {
			return "abc123"
		}
		return ""
	}
	provenance, err := ResolveProvenance(context.Background(), root, getenv)
	if err != nil {
		t.Fatalf("ResolveProvenance: %v", err)
	}
	if provenance.Commit != "abc123" {
		t.Fatalf("Commit = %q, want GITHUB_SHA value", provenance.Commit)
	}
	if provenance.Dirty {
		t.Fatal("Dirty = true for a clean tree")
	}
	if provenance.GeneratedAt.IsZero() || provenance.GeneratedAt.Location().String() != "UTC" {
		t.Fatalf("GeneratedAt = %v, want non-zero UTC time", provenance.GeneratedAt)
	}
}

func TestResolveProvenanceFallsBackToGitAndDetectsDirtyTree(t *testing.T) {
	root := initGitRepo(t)
	noEnv := func(string) string { return "" }

	provenance, err := ResolveProvenance(context.Background(), root, noEnv)
	if err != nil {
		t.Fatalf("ResolveProvenance: %v", err)
	}
	want := gitStdout(t, root, "rev-parse", "HEAD")
	if provenance.Commit != want {
		t.Fatalf("Commit = %q, want HEAD %q", provenance.Commit, want)
	}
	if provenance.Dirty {
		t.Fatal("Dirty = true for a clean tree")
	}

	if err := os.WriteFile(filepath.Join(root, "untracked.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provenance, err = ResolveProvenance(context.Background(), root, noEnv)
	if err != nil {
		t.Fatalf("ResolveProvenance(dirty): %v", err)
	}
	if !provenance.Dirty {
		t.Fatal("Dirty = false after adding an untracked file")
	}
}

func TestTestLineResolvesFunctionDeclaration(t *testing.T) {
	root := t.TempDir()
	source := "package example\n\nimport \"testing\"\n\n// TestFirst is documented.\nfunc TestFirst(t *testing.T) {}\n\nfunc helper() {}\n\nfunc TestSecond(t *testing.T) {\n}\n"
	if err := os.MkdirAll(filepath.Join(root, "backend", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "backend", "pkg", "example_test.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := TestLine(root, "backend/pkg/example_test.go", "TestFirst"); got != 6 {
		t.Fatalf("TestLine(TestFirst) = %d, want 6", got)
	}
	if got := TestLine(root, "backend/pkg/example_test.go", "TestSecond"); got != 10 {
		t.Fatalf("TestLine(TestSecond) = %d, want 10", got)
	}
	if got := TestLine(root, "backend/pkg/example_test.go", "TestMissing"); got != 0 {
		t.Fatalf("TestLine(TestMissing) = %d, want 0", got)
	}
	if got := TestLine(root, "backend/pkg/absent_test.go", "TestFirst"); got != 0 {
		t.Fatalf("TestLine(absent file) = %d, want 0", got)
	}
}

// TestGenerateReportErrorCarriesFailureOutput runs GenerateReport over a
// throwaway module. cmd/conformance-report prints the returned error to
// stderr unchanged, so the error's text is what a CI log shows.
func TestGenerateReportErrorCarriesFailureOutput(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not available")
	}
	root := initGitRepo(t)
	fixture := map[string]string{
		"go.mod": "module fixture.test\n\ngo 1.21\n",
		"failing/failing_test.go": `package failing

import "testing"

func TestPasses(t *testing.T) { t.Log("output of the passing test") }

func TestFails(t *testing.T) { t.Errorf("refresh token %q was accepted", "tampered") }

func TestFailsInSubtest(t *testing.T) {
	t.Run("case", func(t *testing.T) { t.Errorf("subtest saw status %d", 500) })
}
`,
		"broken/broken_test.go": `package broken

import "testing"

func TestNeverBuilds(t *testing.T) { undefinedFixtureSymbol() }
`,
		"exits/exits_test.go": `package exits

import (
	"fmt"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	fmt.Println("fixture setup could not start")
	os.Exit(3)
}

func TestNeverRuns(t *testing.T) {}
`,
	}
	for name, source := range fixture {
		path := filepath.Join(root, "backend", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requirement := func(id, pkg, name string) Requirement {
		file := "backend/" + pkg + "/" + pkg + "_test.go"
		return Requirement{
			ID:            id,
			Applicability: "applicable",
			Tests:         []TestRef{{Package: "./" + pkg, File: file, Name: name}},
		}
	}
	registry := Registry{Requirements: []Requirement{
		requirement("FIX-001", "failing", "TestPasses"),
		requirement("FIX-002", "failing", "TestFails"),
		requirement("FIX-003", "failing", "TestFailsInSubtest"),
		requirement("FIX-004", "broken", "TestNeverBuilds"),
		requirement("FIX-005", "exits", "TestNeverRuns"),
	}}

	report, err := GenerateReport(context.Background(), registry, root, filepath.Join(root, "backend"))
	if err == nil {
		t.Fatal("GenerateReport returned no error for failing packages")
	}
	message := err.Error()
	for _, want := range []string{
		"./failing: exit status 1",
		"failing test TestFails:",
		`refresh token "tampered" was accepted`,
		"failing test TestFailsInSubtest:",
		"subtest saw status 500",
		"./broken: ",
		"undefinedFixtureSymbol",
		"./exits: ",
		"fixture setup could not start",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("error does not contain %q:\n%s", want, message)
		}
	}
	if strings.Contains(message, "output of the passing test") {
		t.Errorf("error carries a passing test's output:\n%s", message)
	}

	wantVerdicts := []Verdict{VerdictPass, VerdictFail, VerdictFail, VerdictMissingTest, VerdictMissingTest}
	if len(report.Requirements) != len(wantVerdicts) {
		t.Fatalf("report has %d requirements, want %d", len(report.Requirements), len(wantVerdicts))
	}
	for i, want := range wantVerdicts {
		if got := report.Requirements[i].Verdict; got != want {
			t.Errorf("%s verdict = %s, want %s", report.Requirements[i].ID, got, want)
		}
	}
}

// TestParseTestEventsHasNoLineLimit feeds an event line and a non-event line
// of 5 MiB each. Failures report lengths, not the lines themselves.
func TestParseTestEventsHasNoLineLimit(t *testing.T) {
	long := strings.Repeat("x", 5<<20)
	event, err := json.Marshal(goTestEvent{Action: "output", Package: "./p", Test: "TestLong", Output: long + " end of event\n"})
	if err != nil {
		t.Fatal(err)
	}
	output := string(event) + "\n" +
		`{"Action":"fail","Package":"./p","Test":"TestLong"}` + "\n" +
		long + " end of line\r\n"

	results, runOutput := parseTestEvents("./p", []byte(output), map[string]struct{}{"TestLong": {}})

	result := results["TestLong"]
	if result.Verdict != VerdictFail {
		t.Fatalf("TestLong verdict = %q, want %s", result.Verdict, VerdictFail)
	}
	if want := long + " end of event"; result.Output != want {
		t.Errorf("test output is %d bytes, want the event's %d bytes unchanged", len(result.Output), len(want))
	}
	if want := long + " end of event\n" + long + " end of line\n"; runOutput != want {
		t.Errorf("run output is %d bytes, want both lines whole (%d bytes)", len(runOutput), len(want))
	}
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	run := func(args ...string) {
		command := exec.Command("git", args...)
		command.Dir = root
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	run("config", "user.email", "test@example.test")
	run("config", "user.name", "test")
	run("config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(root, "tracked.txt"), []byte("tracked"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "tracked.txt")
	run("commit", "-q", "-m", "init")
	return root
}

func gitStdout(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitOutput(context.Background(), dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return out
}

func TestRequirementVerdict(t *testing.T) {
	tests := []struct {
		name          string
		applicability string
		results       []TestResult
		want          Verdict
	}{
		{name: "pass", applicability: "applicable", results: []TestResult{{Verdict: VerdictPass}}, want: VerdictPass},
		{name: "failure blocks", applicability: "applicable", results: []TestResult{{Verdict: VerdictPass}, {Verdict: VerdictFail}}, want: VerdictFail},
		{name: "missing test blocks", applicability: "applicable", results: []TestResult{{Verdict: VerdictMissingTest}}, want: VerdictMissingTest},
		{name: "skip remains check", applicability: "applicable", results: []TestResult{{Verdict: VerdictCheck}}, want: VerdictCheck},
		{name: "tested not applicable", applicability: "not_applicable", results: []TestResult{{Verdict: VerdictPass}}, want: VerdictNotApply},
		{name: "tested deviation", applicability: "deviation", results: []TestResult{{Verdict: VerdictPass}}, want: VerdictDeviation},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requirement := Requirement{Applicability: test.applicability}
			if got := requirementVerdict(requirement, test.results); got != test.want {
				t.Fatalf("requirementVerdict() = %s, want %s", got, test.want)
			}
		})
	}
}
