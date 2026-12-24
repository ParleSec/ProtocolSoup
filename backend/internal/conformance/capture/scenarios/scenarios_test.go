package scenarios

import (
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// TestEveryRequirementHasAnEntry keeps the scenario catalogue and the
// registry in step: every requirement is demonstrated or explained as
// unavailable, never both and never silently missing; and nothing is
// registered for a requirement the registry lacks.
func TestEveryRequirementHasAnEntry(t *testing.T) {
	registry, err := conformance.Embedded()
	if err != nil {
		t.Fatalf("embedded registry: %v", err)
	}
	entries := capture.Entries()
	known := map[string]bool{}
	for _, req := range registry.Requirements {
		known[req.ID] = true
		entry, registered := entries[req.ID]
		if !registered {
			t.Errorf("%s has no capture entry; register scenarios or an unavailable reason", req.ID)
			continue
		}
		for _, kind := range []conformance.ArtefactKind{conformance.KindPassing, conformance.KindFailing} {
			scenarios := entry.Scenarios(kind)
			want := conformance.OutcomeAccepted
			if kind == conformance.KindFailing {
				want = conformance.OutcomeRejected
			}
			reason := strings.TrimSpace(entry.Unavailable[kind])
			switch {
			case len(scenarios) == 0 && reason == "":
				t.Errorf("%s %s has neither a scenario nor an unavailable reason", req.ID, kind)
			case len(scenarios) > 0 && reason != "":
				t.Errorf("%s %s has both a scenario and an unavailable reason", req.ID, kind)
			}
			names := map[string]bool{}
			for _, scenario := range scenarios {
				switch {
				case scenario == nil:
					t.Errorf("%s %s registers a nil scenario", req.ID, kind)
				case scenario.Expected != want:
					t.Errorf("%s %s scenario %q expects %s; a %s scenario expects %s", req.ID, kind, scenario.Name, scenario.Expected, kind, want)
				case scenario.Name == "" || scenario.Description == "" || scenario.Actor == "" || scenario.Run == nil:
					t.Errorf("%s %s scenario is missing a name, description, actor or Run", req.ID, kind)
				case names[scenario.Name]:
					t.Errorf("%s %s registers scenario %q twice", req.ID, kind, scenario.Name)
				}
				if scenario != nil {
					names[scenario.Name] = true
				}
			}
		}
	}
	for id := range entries {
		if !known[id] {
			t.Errorf("capture entry %s is not a registry requirement", id)
		}
	}
}

// TestEveryExampleHasAScenario keeps the example scenarios and the registry
// in step: every registry example has a scenario that captures its value,
// and nothing is registered for an example the registry lacks.
func TestEveryExampleHasAScenario(t *testing.T) {
	registry, err := conformance.Embedded()
	if err != nil {
		t.Fatalf("embedded registry: %v", err)
	}
	scenarios := capture.ExampleScenarios()
	known := map[string]bool{}
	for _, example := range registry.Examples {
		known[example.ID] = true
		scenario, registered := scenarios[example.ID]
		switch {
		case !registered:
			t.Errorf("example %s has no capture scenario", example.ID)
		case strings.TrimSpace(scenario.Description) == "" || scenario.Actor == "" || scenario.Run == nil:
			t.Errorf("example %s scenario is missing a description, actor or Run", example.ID)
		}
	}
	for id := range scenarios {
		if !known[id] {
			t.Errorf("example scenario %s is not a registry example", id)
		}
	}
}

// shardPlan returns the registry and how the catalogue is divided.
func shardPlan(t *testing.T) (conformance.Registry, capture.ShardPlan) {
	t.Helper()
	registry, err := conformance.Embedded()
	if err != nil {
		t.Fatalf("embedded registry: %v", err)
	}
	plan, err := capture.PlanShards(registry)
	if err != nil {
		t.Fatalf("plan shards: %v", err)
	}
	return registry, plan
}

// TestShardsDivideTheWholeCatalogue proves the shards together capture what
// one run would: every registered requirement and example is held by exactly
// one shard, and no shard names a specification the registry lacks.
func TestShardsDivideTheWholeCatalogue(t *testing.T) {
	registry, plan := shardPlan(t)
	specifications := map[string]bool{}
	for _, specification := range registry.Specifications {
		specifications[specification.ID] = true
	}
	held := map[string]string{}
	wallet, examples := 0, 0
	for _, shard := range capture.Shards() {
		if shard.Wallet {
			wallet++
		}
		if shard.Examples {
			examples++
		}
		for _, specification := range shard.Specifications {
			if !specifications[specification] {
				t.Errorf("shard %s names specification %q, which the registry lacks", shard.Name, specification)
			}
		}
		ids := append(append([]string{}, plan.Requirements[shard.Name]...), plan.Examples[shard.Name]...)
		if len(ids) == 0 {
			t.Errorf("shard %s holds nothing", shard.Name)
		}
		for _, id := range ids {
			if other, taken := held[id]; taken {
				t.Errorf("%s is held by shards %s and %s", id, other, shard.Name)
			}
			held[id] = shard.Name
		}
	}
	if wallet != 1 || examples != 1 {
		t.Errorf("%d wallet shards and %d example shards; want one of each", wallet, examples)
	}
	for id := range capture.Entries() {
		if held[id] == "" {
			t.Errorf("requirement %s is in no shard", id)
		}
	}
	for id := range capture.ExampleScenarios() {
		if held[id] == "" {
			t.Errorf("example %s is in no shard", id)
		}
	}
	if want := len(capture.Entries()) + len(capture.ExampleScenarios()); len(held) != want {
		t.Errorf("the shards hold %d requirements and examples; %d are registered", len(held), want)
	}
}

// TestWalletScenariosAreInTheWalletShard catches a requirement whose
// scenarios show the hosted wallet acting but which another shard holds: the
// wallet is the actor when it sends the requests, and the counterparty is
// when the wallet receives its messages.
func TestWalletScenariosAreInTheWalletShard(t *testing.T) {
	for id, entry := range capture.Entries() {
		for _, kind := range []conformance.ArtefactKind{conformance.KindPassing, conformance.KindFailing} {
			for _, scenario := range entry.Scenarios(kind) {
				if scenario == nil || capture.RegisteredWallet(id) {
					continue
				}
				if scenario.Actor == conformance.ActorHostedWallet || scenario.Actor == conformance.ActorCounterparty {
					t.Errorf("%s %s scenario %q has actor %s; register %s with capture.RegisterWallet", id, kind, scenario.Name, scenario.Actor, id)
				}
			}
		}
	}
}

// shardSets builds the set each shard would write for one build, with
// nothing captured but every requirement present. Each shard began a second
// before the one listed before it, and what it obtained expires an hour
// after that one's.
func shardSets(plan capture.ShardPlan) map[string]*conformance.ArtefactSet {
	began := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	sets := map[string]*conformance.ArtefactSet{}
	for i, shard := range capture.Shards() {
		set := &conformance.ArtefactSet{
			SchemaVersion: conformance.ArtefactSchemaVersion,
			Commit:        "0123abcd",
			CapturedAt:    began.Add(time.Duration(len(capture.Shards())-i) * time.Second),
			PublishAfter:  began.Add(time.Duration(i+1) * time.Hour),
			BaseURLs:      map[string]string{"base": "https://protocolsoup.com", "wallet": "https://wallet.protocolsoup.com", "counterparty": ""},
		}
		for _, id := range plan.Requirements[shard.Name] {
			set.Requirements = append(set.Requirements, conformance.RequirementArtefacts{ID: id})
		}
		for _, id := range plan.Examples[shard.Name] {
			set.Examples = append(set.Examples, conformance.CapturedExample{ID: id})
		}
		sets[shard.Name] = set
	}
	return sets
}

// TestMergeShardsBuildsTheSetOneRunWrites proves the merged set lists every
// requirement and example in the order a single run writes them, from the
// moment the first shard began until the last thing any shard obtained has
// expired.
func TestMergeShardsBuildsTheSetOneRunWrites(t *testing.T) {
	registry, plan := shardPlan(t)
	sets := shardSets(plan)
	merged, err := capture.MergeShards(registry, sets)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if len(merged.Requirements) != len(capture.Entries()) || len(merged.Examples) != len(capture.ExampleScenarios()) {
		t.Fatalf("merged %d requirements and %d examples; want %d and %d",
			len(merged.Requirements), len(merged.Examples), len(capture.Entries()), len(capture.ExampleScenarios()))
	}
	for i := 1; i < len(merged.Requirements); i++ {
		if merged.Requirements[i-1].ID >= merged.Requirements[i].ID {
			t.Fatalf("requirements out of order: %s before %s", merged.Requirements[i-1].ID, merged.Requirements[i].ID)
		}
	}
	position := 0
	for _, definition := range registry.Examples {
		if position < len(merged.Examples) && merged.Examples[position].ID == definition.ID {
			position++
		}
	}
	if position != len(merged.Examples) {
		t.Fatalf("examples are not in registry order: %+v", merged.Examples)
	}
	// shardSets gives the last shard both the earliest start and the latest
	// expiry.
	shards := capture.Shards()
	last := sets[shards[len(shards)-1].Name]
	if !merged.CapturedAt.Equal(last.CapturedAt) || !merged.PublishAfter.Equal(last.PublishAfter) {
		t.Fatalf("merged set captured at %s, published after %s; want the earliest start %s and the latest expiry %s",
			merged.CapturedAt, merged.PublishAfter, last.CapturedAt, last.PublishAfter)
	}
	if merged.Commit != "0123abcd" || merged.BaseURLs["base"] != "https://protocolsoup.com" {
		t.Fatalf("merged set is of commit %q from %v", merged.Commit, merged.BaseURLs)
	}
}

// TestMergeShardsRefusesACaptureThatIsNotWhole proves no set is published
// from part of a capture, from two builds, or from two deployments.
func TestMergeShardsRefusesACaptureThatIsNotWhole(t *testing.T) {
	registry, plan := shardPlan(t)
	shards := capture.Shards()
	one, another := shards[0].Name, shards[1].Name
	for name, test := range map[string]struct {
		spoil func(sets map[string]*conformance.ArtefactSet)
		want  string
	}{
		"a shard that did not finish": {
			spoil: func(sets map[string]*conformance.ArtefactSet) { delete(sets, another) },
			want:  `shard "` + another + `" was not captured`,
		},
		"a shard from another build": {
			spoil: func(sets map[string]*conformance.ArtefactSet) { sets[another].Commit = "89abcdef" },
			want:  `is of commit "89abcdef"`,
		},
		"a shard from another deployment": {
			spoil: func(sets map[string]*conformance.ArtefactSet) {
				sets[another].BaseURLs = map[string]string{"base": "http://localhost:8080", "wallet": "", "counterparty": ""}
			},
			want: "was captured from",
		},
		"a shard that stopped part way": {
			spoil: func(sets map[string]*conformance.ArtefactSet) {
				sets[one].Requirements = sets[one].Requirements[1:]
			},
			want: plan.Requirements[one][0] + " is missing",
		},
		"a requirement captured by a shard that does not hold it": {
			spoil: func(sets map[string]*conformance.ArtefactSet) {
				sets[one].Requirements = append(sets[one].Requirements, sets[another].Requirements[0])
			},
			want: plan.Requirements[another][0] + " is not the shard's to capture",
		},
		"an example captured by a shard that does not hold it": {
			spoil: func(sets map[string]*conformance.ArtefactSet) {
				sets[one].Examples = append(sets[one].Examples, conformance.CapturedExample{ID: registry.Examples[0].ID})
			},
			want: "which it does not hold",
		},
		"a set of another schema version": {
			spoil: func(sets map[string]*conformance.ArtefactSet) { sets[one].SchemaVersion-- },
			want:  "schema version",
		},
	} {
		sets := shardSets(plan)
		test.spoil(sets)
		if merged, err := capture.MergeShards(registry, sets); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: merged = %v, err = %v; want an error containing %q", name, merged != nil, err, test.want)
		}
	}
}
