package capture

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
)

// Shard is one part of a capture, run on a machine of its own.
//
// A capture sends one request a second, so that it stays inside what a
// deployment accepts from one client network. From one machine it takes as
// long as every scenario in turn. Each machine is a client network with an
// allowance of its own, so a capture split into shards takes as long as its
// longest shard, and the shards together capture what one run would.
//
// Two machines can leave from one address. They then share one allowance, and
// the deployment's request limiter refuses what is over it. A shard waits as
// long as each refusal says and sends the request again (Env.send), so shards
// that share an address take longer and capture the same.
type Shard struct {
	// Name identifies the shard to the command and in the file it writes.
	Name string
	// Specifications are the registry specifications whose requirements the
	// shard captures, apart from the requirements the wallet shard holds.
	Specifications []string
	// Wallet marks the one shard that has the hosted wallet act. The wallet
	// sends its requests to the main app from one address whatever machine
	// asked it to, so every requirement registered with RegisterWallet is
	// captured by this shard, in turn, on one pace.
	Wallet bool
	// Examples marks the one shard that captures the registry examples.
	Examples bool
}

// shards lists every shard. A specification's scenarios were written to run
// in turn, so a specification is never divided between two shards that are
// not the wallet shard.
var shards = []Shard{
	{Name: "wallet", Wallet: true},
	{Name: "oauth2", Specifications: []string{"rfc6749", "rfc7636", "rfc8414", "rfc9068", "rfc9207", "rfc9449"}},
	{Name: "oidc", Specifications: []string{"oidc-core", "oidc-discovery", "oidc-registration"}},
	{Name: "credentials", Examples: true, Specifications: []string{
		"oid4vci", "oid4vp", "haip", "rfc9901", "iso18013-5", "iso18013-7", "vc-data-integrity", "cid",
	}},
	{Name: "ssf", Specifications: []string{"ssf", "rfc8417", "rfc8935", "rfc8936"}},
	{Name: "scim-schema", Specifications: []string{"rfc7643"}},
	{Name: "scim-protocol", Specifications: []string{"rfc7644"}},
}

// Shards returns every shard, in the order a merged set is built from them.
func Shards() []Shard {
	return slices.Clone(shards)
}

// walletEntries holds the requirement IDs registered with RegisterWallet.
var walletEntries = map[string]bool{}

// RegisterWallet is Register for a requirement that has a scenario in which
// the hosted wallet acts: one that calls the wallet's API or delivers a
// response to its callback. The wallet shard captures it.
func RegisterWallet(id string, entry Entry) {
	Register(id, entry)
	walletEntries[id] = true
}

// RegisteredWallet reports whether requirement id was registered with
// RegisterWallet.
func RegisteredWallet(id string) bool {
	return walletEntries[id]
}

// ShardPlan says which shard captures each registered requirement and
// example: shard name to requirement IDs in the order a run captures them,
// and to example IDs in registry order.
type ShardPlan struct {
	Requirements map[string][]string
	Examples     map[string][]string
}

// PlanShards assigns every registered requirement and example of registry to
// one shard. It fails when a requirement's specification has no shard, so a
// new specification cannot be left out of the capture unnoticed.
func PlanShards(registry conformance.Registry) (ShardPlan, error) {
	plan := ShardPlan{Requirements: map[string][]string{}, Examples: map[string][]string{}}
	wallet, examples := "", ""
	bySpecification := map[string]string{}
	for _, shard := range shards {
		if shard.Wallet {
			wallet = shard.Name
		}
		if shard.Examples {
			examples = shard.Name
		}
		for _, specification := range shard.Specifications {
			bySpecification[specification] = shard.Name
		}
	}
	for _, requirement := range registry.Requirements {
		if _, registered := entries[requirement.ID]; !registered {
			continue
		}
		name := wallet
		if !walletEntries[requirement.ID] {
			var assigned bool
			if name, assigned = bySpecification[requirement.Specification]; !assigned {
				return ShardPlan{}, fmt.Errorf("%s: specification %q is in no capture shard", requirement.ID, requirement.Specification)
			}
		}
		plan.Requirements[name] = append(plan.Requirements[name], requirement.ID)
	}
	for name := range plan.Requirements {
		sort.Strings(plan.Requirements[name])
	}
	for _, definition := range registry.Examples {
		if _, registered := exampleScenarios[definition.ID]; registered {
			plan.Examples[examples] = append(plan.Examples[examples], definition.ID)
		}
	}
	return plan, nil
}

// RunShard captures the requirements and examples shard name holds. A shard
// other than the wallet shard refuses to call the hosted wallet, so a
// requirement placed in the wrong shard fails where it is seen and the
// wallet is never driven from two machines at once.
func RunShard(ctx context.Context, env *Env, recorder *Recorder, commit, name string, progress io.Writer) (*conformance.ArtefactSet, []Mismatch, error) {
	registry, err := conformance.Embedded()
	if err != nil {
		return nil, nil, fmt.Errorf("embedded registry: %w", err)
	}
	plan, err := PlanShards(registry)
	if err != nil {
		return nil, nil, err
	}
	for _, shard := range shards {
		if shard.Name != name {
			continue
		}
		ids := slices.Concat(plan.Requirements[name], plan.Examples[name])
		if len(ids) == 0 {
			return nil, nil, fmt.Errorf("shard %q holds no requirement or example", name)
		}
		if !shard.Wallet {
			env.shardWithoutWallet = name
		}
		return Run(ctx, env, recorder, commit, ids, progress)
	}
	return nil, nil, fmt.Errorf("no shard is named %q", name)
}

// MergeShards joins the sets the shards of one capture wrote, keyed by shard
// name, into the set a single run would have written. It refuses a capture
// that is not whole: every shard must be there, from the same build and the
// same apps, with exactly the requirements it holds.
func MergeShards(registry conformance.Registry, sets map[string]*conformance.ArtefactSet) (*conformance.ArtefactSet, error) {
	plan, err := PlanShards(registry)
	if err != nil {
		return nil, err
	}
	var merged *conformance.ArtefactSet
	captured := map[string]conformance.CapturedExample{}
	for _, shard := range shards {
		set := sets[shard.Name]
		if set == nil {
			return nil, fmt.Errorf("shard %q was not captured", shard.Name)
		}
		if set.SchemaVersion != conformance.ArtefactSchemaVersion {
			return nil, fmt.Errorf("shard %q has schema version %d, want %d", shard.Name, set.SchemaVersion, conformance.ArtefactSchemaVersion)
		}
		ids := make([]string, 0, len(set.Requirements))
		for _, requirement := range set.Requirements {
			ids = append(ids, requirement.ID)
		}
		sort.Strings(ids)
		if want := plan.Requirements[shard.Name]; !slices.Equal(ids, want) {
			return nil, fmt.Errorf("shard %q captured %d requirements; it holds %d: %s", shard.Name, len(ids), len(want), strings.Join(difference(want, ids), ", "))
		}
		for _, example := range set.Examples {
			if !slices.Contains(plan.Examples[shard.Name], example.ID) {
				return nil, fmt.Errorf("shard %q captured example %q, which it does not hold", shard.Name, example.ID)
			}
			captured[example.ID] = example
		}

		if merged == nil {
			merged = &conformance.ArtefactSet{
				SchemaVersion: set.SchemaVersion,
				Commit:        set.Commit,
				CapturedAt:    set.CapturedAt,
				PublishAfter:  set.PublishAfter,
				BaseURLs:      set.BaseURLs,
			}
		}
		if set.Commit != merged.Commit {
			return nil, fmt.Errorf("shard %q is of commit %q; shard %q is of %q", shard.Name, set.Commit, shards[0].Name, merged.Commit)
		}
		if !maps.Equal(set.BaseURLs, merged.BaseURLs) {
			return nil, fmt.Errorf("shard %q was captured from %v; shard %q from %v", shard.Name, set.BaseURLs, shards[0].Name, merged.BaseURLs)
		}
		// The merged set says when the capture began, and when the last
		// thing any shard obtained stops being usable.
		if set.CapturedAt.Before(merged.CapturedAt) {
			merged.CapturedAt = set.CapturedAt
		}
		if set.PublishAfter.After(merged.PublishAfter) {
			merged.PublishAfter = set.PublishAfter
		}
		merged.Requirements = append(merged.Requirements, set.Requirements...)
	}
	sort.Slice(merged.Requirements, func(i, j int) bool { return merged.Requirements[i].ID < merged.Requirements[j].ID })
	for _, definition := range registry.Examples {
		if example, ok := captured[definition.ID]; ok {
			merged.Examples = append(merged.Examples, example)
		}
	}
	return merged, nil
}

// difference lists what is in one of the two ID lists and not the other,
// saying which.
func difference(want, got []string) []string {
	var out []string
	for _, id := range want {
		if !slices.Contains(got, id) {
			out = append(out, id+" is missing")
		}
	}
	for _, id := range got {
		if !slices.Contains(want, id) {
			out = append(out, id+" is not the shard's to capture")
		}
	}
	return out
}
