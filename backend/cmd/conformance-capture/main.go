// Command conformance-capture sends each conformance requirement's passing
// and failing scenario to a deployed ProtocolSoup, captures each registry
// example's value from a real exchange, and writes the recorded exchanges to
// artifacts/vc-conformance/artefacts.json, which the next image of the same
// commit serves on the requirement and example pages. Run it from backend/.
//
// A capture is paced to what a deployment accepts from one client network, so
// from one machine it takes as long as every scenario in turn. With -shard it
// captures one part of the catalogue and writes it to
// artifacts/vc-conformance/shards/<shard>.json; machines that each run one
// shard finish together in the time of the longest. With -merge it captures
// nothing: it joins the shard files in the directory it is given into
// artefacts.json, and refuses a capture that is not whole.
//
// With -published-examples it captures nothing. It reads the examples the
// target publishes now and writes them to
// artifacts/vc-conformance/published-examples.json, which the image of the
// next build carries so an example page keeps a value until that build's own
// capture publishes.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	_ "github.com/ParleSec/ProtocolSoup/internal/conformance/capture/scenarios"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "conformance-capture:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("conformance-capture", flag.ContinueOnError)
	target := flags.String("target", "", `"production" for ProtocolSoup's deployed apps, or "local" for servers on localhost (required)`)
	port := flags.Int("port", 8080, "local main app port (-target local)")
	walletPort := flags.Int("wallet-port", 0, "local wallet harness port, 0 when not running (-target local)")
	counterpartyPort := flags.Int("counterparty-port", 0, "local conformance counterparty port, 0 when not running (-target local)")
	productionCounterparty := flags.Bool("production-counterparty", false, "use the deployed conformance counterparty with local servers (-target local)")
	commit := flags.String("commit", "", "commit the deployed apps must report on /health; defaults to what the main app reports")
	only := flags.String("only", "", "comma-separated requirement and example IDs to capture; all registered when empty")
	shard := flags.String("shard", "", "capture one shard of the catalogue ("+strings.Join(shardNames(), ", ")+") and write it to artifacts/vc-conformance/shards/")
	merge := flags.String("merge", "", "capture nothing: join the shard files in this directory into artefacts.json")
	rpm := flags.Int("rpm", capture.DefaultRequestsPerMinute, "requests per minute against the deployed apps")
	publishedExamples := flags.Bool("published-examples", false, "capture nothing: read the examples the main app publishes now, for the image of the next build to carry")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if *shard != "" && strings.TrimSpace(*only) != "" {
		return fmt.Errorf("-shard and -only each say what to capture; give one")
	}

	// The set always lands where the image build copies it from, as the
	// conformance report does.
	backendDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("resolve backend directory: %w", err)
	}
	outputDir := filepath.Join(filepath.Dir(backendDir), "artifacts", "vc-conformance")
	outputPath := filepath.Join(outputDir, "artefacts.json")

	if *merge != "" {
		return mergeShards(*merge, outputPath)
	}

	portsSet := false
	flags.Visit(func(f *flag.Flag) {
		portsSet = portsSet || f.Name == "port" || f.Name == "wallet-port" || f.Name == "counterparty-port" || f.Name == "production-counterparty"
	})
	origins, err := resolveOrigins(*target, portsSet, *port, *walletPort, *counterpartyPort, *productionCounterparty)
	if err != nil {
		return err
	}
	baseURL, walletURL, counterpartyURL := origins.Base, origins.Wallet, origins.Counterparty

	if *publishedExamples {
		return readPublishedExamples(ctx, baseURL, filepath.Join(outputDir, "published-examples.json"))
	}

	// Artefacts are only meaningful for the build that produced them, so the
	// run refuses to start unless every app it talks to serves that build.
	deployed, err := healthCommit(ctx, baseURL)
	if err != nil {
		return err
	}
	expected := strings.TrimSpace(*commit)
	if expected == "" {
		expected = deployed
	}
	if expected == "" {
		return fmt.Errorf("%s/health reports no commit; set BUILD_COMMIT on the server or pass -commit", baseURL)
	}
	if deployed != expected {
		return fmt.Errorf("%s/health reports commit %q, want %q", baseURL, deployed, expected)
	}
	for _, origin := range []string{walletURL, counterpartyURL} {
		if origin == "" {
			continue
		}
		// A local run may use the deployed counterparty, which serves
		// production's commit rather than the local build's. Its routes are
		// what the local scenarios are written against, and a local set is
		// never published, so only its reachability matters there.
		if *target == "local" && origin == capture.ProductionCounterpartyURL {
			if _, err := healthCommit(ctx, origin); err != nil {
				return err
			}
			continue
		}
		originCommit, err := healthCommit(ctx, origin)
		if err != nil {
			return err
		}
		if originCommit != expected {
			return fmt.Errorf("%s/health reports commit %q, want %q", origin, originCommit, expected)
		}
	}

	recorder := capture.NewRecorder(nil)
	env := capture.NewEnv(baseURL, walletURL, counterpartyURL, recorder, *rpm)
	var set *conformance.ArtefactSet
	var mismatches []capture.Mismatch
	if *shard != "" {
		outputPath = filepath.Join(outputDir, "shards", *shard+".json")
		set, mismatches, err = capture.RunShard(ctx, env, recorder, expected, *shard, os.Stdout)
	} else {
		var ids []string
		if strings.TrimSpace(*only) != "" {
			ids = strings.Split(*only, ",")
		}
		set, mismatches, err = capture.Run(ctx, env, recorder, expected, ids, os.Stdout)
	}
	if err != nil {
		return err
	}

	if err := writeJSONFile(outputPath, set); err != nil {
		return err
	}
	fmt.Printf("conformance-capture: wrote %d requirements and %d examples for commit %s to %s (publish after %s)\n",
		len(set.Requirements), len(set.Examples), expected, outputPath, set.PublishAfter.Format(time.RFC3339))

	if len(mismatches) > 0 {
		for _, mismatch := range mismatches {
			fmt.Fprintln(os.Stderr, "conformance-capture: mismatch:", mismatch)
		}
		return fmt.Errorf("%d scenario(s) did not behave as a conformant server would", len(mismatches))
	}
	return nil
}

// shardNames lists the shards a capture can be split into.
func shardNames() []string {
	var names []string
	for _, shard := range capture.Shards() {
		names = append(names, shard.Name)
	}
	return names
}

// mergeShards joins the shard files in dir, one <shard>.json per shard, into
// the artefact set at outputPath. The files are read through dir opened as a
// root, so no file name and no symbolic link inside the directory leads to a
// file outside it.
func mergeShards(dir, outputPath string) error {
	registry, err := conformance.Embedded()
	if err != nil {
		return fmt.Errorf("embedded registry: %w", err)
	}
	shards, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open the shard directory: %w", err)
	}
	defer shards.Close()
	sets := map[string]*conformance.ArtefactSet{}
	for _, name := range shardNames() {
		data, err := shards.ReadFile(name + ".json")
		if os.IsNotExist(err) {
			continue // MergeShards names the shard that is missing
		}
		if err != nil {
			return err
		}
		var set conformance.ArtefactSet
		if err := json.Unmarshal(data, &set); err != nil {
			return fmt.Errorf("parse shard %q: %w", name, err)
		}
		sets[name] = &set
	}
	set, err := capture.MergeShards(registry, sets)
	if err != nil {
		return err
	}
	if err := writeJSONFile(outputPath, set); err != nil {
		return err
	}
	fmt.Printf("conformance-capture: joined %d shards into %d requirements and %d examples for commit %s at %s (publish after %s)\n",
		len(sets), len(set.Requirements), len(set.Examples), set.Commit, outputPath, set.PublishAfter.Format(time.RFC3339))
	return nil
}

// readPublishedExamples writes the examples the app at baseURL publishes now
// to outputPath. An example it does not publish, or whose value this build's
// registry no longer describes, is named and left out.
func readPublishedExamples(ctx context.Context, baseURL, outputPath string) error {
	registry, err := conformance.Embedded()
	if err != nil {
		return fmt.Errorf("embedded registry: %w", err)
	}
	set, skipped, err := capture.ReadPublished(ctx, baseURL, registry)
	if err != nil {
		return err
	}
	for _, reason := range skipped {
		fmt.Println("conformance-capture: left out:", reason)
	}
	if err := writeJSONFile(outputPath, set); err != nil {
		return err
	}
	fmt.Printf("conformance-capture: wrote %d of %d examples published by %s to %s\n",
		len(set.Examples), len(registry.Examples), baseURL, outputPath)
	for _, example := range set.Examples {
		fmt.Printf("conformance-capture:   %s from commit %s, captured %s\n",
			example.ID, example.Commit, example.CapturedAt.Format(time.RFC3339))
	}
	return nil
}

// writeJSONFile writes value to path as indented JSON, creating its directory.
func writeJSONFile(path string, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, encoded, 0o644)
}

// resolveOrigins picks the apps a run talks to. The run never takes an
// origin as text: -target selects ProtocolSoup's production origins or
// localhost, and local ports are numbers, so every request goes to one of
// those apps and to nothing else.
func resolveOrigins(target string, portsSet bool, port, walletPort, counterpartyPort int, productionCounterparty bool) (capture.Origins, error) {
	switch target {
	case "production":
		if portsSet {
			return capture.Origins{}, fmt.Errorf("-port, -wallet-port, -counterparty-port and -production-counterparty apply only to -target local")
		}
		return capture.ProductionOrigins(), nil
	case "local":
		return capture.LocalOrigins(port, walletPort, counterpartyPort, productionCounterparty)
	case "":
		return capture.Origins{}, fmt.Errorf(`-target is required: "production" or "local"`)
	default:
		return capture.Origins{}, fmt.Errorf(`-target must be "production" or "local", got %q`, target)
	}
}

// healthCommit reads the commit an app reports on /health.
func healthCommit(ctx context.Context, origin string) (string, error) {
	target := origin + "/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", capture.UserAgent)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("GET %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s answered %d", target, resp.StatusCode)
	}
	var health struct {
		Commit string `json:"commit"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return "", fmt.Errorf("parse %s: %w", target, err)
	}
	return strings.TrimSpace(health.Commit), nil
}
