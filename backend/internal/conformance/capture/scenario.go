package capture

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
)

// Scenario is one capture: it sends real requests and reports what the
// server did with them.
type Scenario struct {
	Name        string
	Description string
	Actor       conformance.ArtefactActor
	// Expected is what a conformant server does: accept a passing scenario,
	// reject a failing one.
	Expected conformance.ArtefactOutcome
	// Run performs the scenario and returns the server's outcome. An error
	// means the exchange went somewhere neither outcome describes (a 5xx, an
	// unexpected error code), which the runner reports rather than records.
	Run func(ctx context.Context, env *Env) (conformance.ArtefactOutcome, error)
}

// Entry says how a requirement is demonstrated. Each kind is either
// scenarios or an unavailable reason. A requirement has one passing
// scenario, the conformant exchange, and as many failing scenarios as there
// are distinct ways to break it that a real server or counterparty refuses.
type Entry struct {
	Passing     *Scenario
	Failing     []*Scenario
	Unavailable map[conformance.ArtefactKind]string
}

// Scenarios returns the scenarios registered for kind.
func (e Entry) Scenarios(kind conformance.ArtefactKind) []*Scenario {
	if kind == conformance.KindPassing {
		if e.Passing == nil {
			return nil
		}
		return []*Scenario{e.Passing}
	}
	return e.Failing
}

// entries maps a registry requirement ID to how it is demonstrated. The
// scenario packages fill it from init; package scenarios imports them all
// and checks every registry row is covered.
var entries = map[string]Entry{}

// Register records how requirement id is demonstrated. Scenario packages
// call it from init; registering an ID twice is a programming error.
func Register(id string, entry Entry) {
	if _, exists := entries[id]; exists {
		panic("capture: duplicate entry for " + id)
	}
	entries[id] = entry
}

// Entries returns a copy of the registered entries.
func Entries() map[string]Entry {
	out := make(map[string]Entry, len(entries))
	for id, entry := range entries {
		out[id] = entry
	}
	return out
}

// Mismatch is a scenario whose outcome was not the conformant one, or that
// could not be completed.
type Mismatch struct {
	ID       string
	Kind     conformance.ArtefactKind
	Scenario string
	Reason   string
}

func (m Mismatch) String() string {
	return fmt.Sprintf("%s %s (%s): %s", m.ID, m.Kind, m.Scenario, m.Reason)
}

// Run captures every registered requirement and example, or only those in
// only when it is non-empty, and returns the artefact set. A requirement
// mismatch is recorded truthfully in the set as well as returned, so the
// caller can fail loudly. An example whose value fails a check is returned
// as a mismatch and left out of the set.
//
// Each requirement and example is reported to progress as it finishes, with
// the request slots it used, so a run that is stopped has said how far it
// got and where its time went. A nil progress reports nothing.
func Run(ctx context.Context, env *Env, recorder *Recorder, commit string, only []string, progress io.Writer) (*conformance.ArtefactSet, []Mismatch, error) {
	report := func(format string, args ...any) {
		if progress != nil {
			fmt.Fprintf(progress, "conformance-capture: "+format+"\n", args...)
		}
	}
	runStarted, runSlots, runRefusals := time.Now(), env.Slots(), env.Refusals()
	wanted := map[string]bool{}
	for _, id := range only {
		wanted[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	ids := make([]string, 0, len(entries))
	for id := range entries {
		if len(wanted) > 0 && !wanted[id] {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	set := &conformance.ArtefactSet{
		SchemaVersion: conformance.ArtefactSchemaVersion,
		Commit:        commit,
		CapturedAt:    time.Now().UTC(),
		BaseURLs: map[string]string{
			"base":         env.BaseURL,
			"wallet":       env.WalletURL,
			"counterparty": env.CounterpartyURL,
		},
	}
	var mismatches []Mismatch
	for _, id := range ids {
		entry := entries[id]
		result := conformance.RequirementArtefacts{ID: id}
		started, slots, scenarios, before := time.Now(), env.Slots(), 0, len(mismatches)
		if len(entry.Unavailable) > 0 {
			result.Unavailable = map[conformance.ArtefactKind]string{}
			for kind, reason := range entry.Unavailable {
				result.Unavailable[kind] = reason
			}
		}
		for _, kind := range []conformance.ArtefactKind{conformance.KindPassing, conformance.KindFailing} {
			for _, scenario := range entry.Scenarios(kind) {
				scenarios++
				_ = recorder.Take()
				outcome, err := scenario.Run(ctx, env)
				exchanges := recorder.Take()
				if ctx.Err() != nil {
					return nil, mismatches, ctx.Err()
				}
				if err != nil {
					mismatches = append(mismatches, Mismatch{ID: id, Kind: kind, Scenario: scenario.Name, Reason: err.Error()})
					continue
				}
				if outcome != scenario.Expected {
					mismatches = append(mismatches, Mismatch{ID: id, Kind: kind, Scenario: scenario.Name,
						Reason: fmt.Sprintf("production %s it; a conformant server %s it", outcome, scenario.Expected)})
				}
				artefact := conformance.Artefact{
					Scenario:    scenario.Name,
					Actor:       scenario.Actor,
					Description: scenario.Description,
					Expected:    scenario.Expected,
					Outcome:     outcome,
					Exchanges:   exchanges,
				}
				if kind == conformance.KindPassing {
					result.Passing = &artefact
				} else {
					result.Failing = append(result.Failing, artefact)
				}
			}
		}
		set.Requirements = append(set.Requirements, result)
		if scenarios > 0 {
			report("%s: scenarios %d, mismatches %d, request slots %d, %s",
				id, scenarios, len(mismatches)-before, env.Slots()-slots, time.Since(started).Round(time.Second))
		}
	}

	registry, err := conformance.Embedded()
	if err != nil {
		return nil, mismatches, fmt.Errorf("embedded registry: %w", err)
	}
	for _, definition := range registry.Examples {
		if len(wanted) > 0 && !wanted[strings.ToUpper(definition.ID)] {
			continue
		}
		scenario, registered := exampleScenarios[definition.ID]
		if !registered {
			continue
		}
		started, slots := time.Now(), env.Slots()
		captured, err := captureExample(ctx, env, recorder, definition, scenario)
		if ctx.Err() != nil {
			return nil, mismatches, ctx.Err()
		}
		outcome := "captured"
		if err != nil {
			mismatches = append(mismatches, Mismatch{ID: definition.ID, Kind: kindExample, Scenario: "value", Reason: err.Error()})
			outcome = "mismatch"
		} else {
			set.Examples = append(set.Examples, *captured)
		}
		report("example %s: %s, request slots %d, %s",
			definition.ID, outcome, env.Slots()-slots, time.Since(started).Round(time.Second))
	}
	report("requirements %d, examples %d, mismatches %d, request slots %d, %s",
		len(set.Requirements), len(set.Examples), len(mismatches), env.Slots()-runSlots, time.Since(runStarted).Round(time.Second))
	if refusals := env.Refusals() - runRefusals; refusals > 0 {
		report("the request limiter refused %d requests, each sent again after the wait it named: another client is sending from this run's network address",
			refusals)
	}
	set.PublishAfter = env.PublishAfter().UTC()
	if set.PublishAfter.Before(set.CapturedAt) {
		set.PublishAfter = set.CapturedAt
	}
	return set, mismatches, nil
}
