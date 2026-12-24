package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"gopkg.in/yaml.v3"
)

func TestResolveOriginsOffersOnlyProductionOrLocalhost(t *testing.T) {
	production, err := resolveOrigins("production", false, 8080, 0, 0, false)
	if err != nil || production != capture.ProductionOrigins() {
		t.Fatalf("production = %+v, %v", production, err)
	}
	local, err := resolveOrigins("local", true, 8181, 8282, 8383, false)
	want := capture.Origins{Base: "http://localhost:8181", Wallet: "http://localhost:8282", Counterparty: "http://localhost:8383"}
	if err != nil || local != want {
		t.Fatalf("local = %+v, %v", local, err)
	}
	for name, call := range map[string]func() (capture.Origins, error){
		"missing target": func() (capture.Origins, error) { return resolveOrigins("", false, 8080, 0, 0, false) },
		"unknown target": func() (capture.Origins, error) {
			return resolveOrigins("https://example.com", false, 8080, 0, 0, false)
		},
		"ports with production":   func() (capture.Origins, error) { return resolveOrigins("production", true, 9000, 0, 0, false) },
		"out-of-range local port": func() (capture.Origins, error) { return resolveOrigins("local", true, 70000, 0, 0, false) },
		"two counterparties":      func() (capture.Origins, error) { return resolveOrigins("local", true, 8181, 0, 8383, true) },
	} {
		if origins, err := call(); err == nil {
			t.Fatalf("%s: got %+v; want an error", name, origins)
		}
	}
}

// TestDeployWorkflowCapturesEveryShard keeps the deploy workflow and the
// command in step: the capture job runs one runner per shard, and the set is
// published only when every shard the command knows has been captured.
func TestDeployWorkflowCapturesEveryShard(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "deploy-production.yml"))
	if err != nil {
		t.Fatalf("read the deploy workflow: %v", err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Shard []string `yaml:"shard"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("parse the deploy workflow: %v", err)
	}
	got, want := workflow.Jobs["capture-artefacts"].Strategy.Matrix.Shard, shardNames()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the capture-artefacts job runs shards %v; the command's shards are %v", got, want)
	}
}

// TestMergeShardsJoinsTheShardFiles proves -merge writes one set from the
// shard files of a directory, and writes nothing when a shard's file is not
// there.
func TestMergeShardsJoinsTheShardFiles(t *testing.T) {
	registry, err := conformance.Embedded()
	if err != nil {
		t.Fatalf("embedded registry: %v", err)
	}
	plan, err := capture.PlanShards(registry)
	if err != nil {
		t.Fatalf("plan shards: %v", err)
	}
	dir := t.TempDir()
	requirements := 0
	for _, name := range shardNames() {
		set := conformance.ArtefactSet{SchemaVersion: conformance.ArtefactSchemaVersion, Commit: "0123abcd"}
		for _, id := range plan.Requirements[name] {
			set.Requirements = append(set.Requirements, conformance.RequirementArtefacts{ID: id})
		}
		requirements += len(set.Requirements)
		if err := writeJSONFile(filepath.Join(dir, name+".json"), set); err != nil {
			t.Fatal(err)
		}
	}

	output := filepath.Join(t.TempDir(), "artefacts.json")
	if err := mergeShards(dir, output); err != nil {
		t.Fatalf("merge: %v", err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var merged conformance.ArtefactSet
	if err := json.Unmarshal(data, &merged); err != nil {
		t.Fatalf("parse the merged set: %v", err)
	}
	if merged.Commit != "0123abcd" || len(merged.Requirements) != requirements || requirements == 0 {
		t.Fatalf("merged set of commit %q has %d requirements; the shards hold %d", merged.Commit, len(merged.Requirements), requirements)
	}

	missing := shardNames()[0]
	if err := os.Remove(filepath.Join(dir, missing+".json")); err != nil {
		t.Fatal(err)
	}
	unwritten := filepath.Join(t.TempDir(), "artefacts.json")
	err = mergeShards(dir, unwritten)
	if err == nil || !strings.Contains(err.Error(), `shard "`+missing+`" was not captured`) {
		t.Fatalf("merge without the %s shard = %v; want it refused", missing, err)
	}
	if _, statErr := os.Stat(unwritten); !os.IsNotExist(statErr) {
		t.Fatal("a set was written from a capture with a shard missing")
	}
}

// TestMergeShardsReadsOnlyInsideTheDirectory proves a shard file that is a
// symbolic link to a file outside the directory is refused, not followed.
func TestMergeShardsReadsOnlyInsideTheDirectory(t *testing.T) {
	name := shardNames()[0] + ".json"
	outside := filepath.Join(t.TempDir(), name)
	set := conformance.ArtefactSet{SchemaVersion: conformance.ArtefactSchemaVersion, Commit: "0123abcd"}
	if err := writeJSONFile(outside, set); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
		t.Skipf("this machine does not let the test make a symbolic link: %v", err)
	}

	unwritten := filepath.Join(t.TempDir(), "artefacts.json")
	err := mergeShards(dir, unwritten)
	if err == nil || !strings.Contains(err.Error(), "path escapes from parent") {
		t.Fatalf("merge of a shard file linked from outside the directory = %v; want the read refused", err)
	}
	if _, statErr := os.Stat(unwritten); !os.IsNotExist(statErr) {
		t.Fatal("a set was written from a file outside the shard directory")
	}
}
