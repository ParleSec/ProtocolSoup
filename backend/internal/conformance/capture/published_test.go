package capture

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
)

// publishedRegistry is a registry whose one example is the test token.
func publishedRegistry() conformance.Registry {
	return conformance.Registry{Examples: []conformance.Example{tokenDefinition()}}
}

// capturedToken captures the test token for real, as a capture run does.
func capturedToken(t *testing.T) conformance.CapturedExample {
	t.Helper()
	issuer := newExampleIssuer(t)
	env, recorder := issuer.env()
	captured, err := captureExample(context.Background(), env, recorder, tokenDefinition(), tokenScenario())
	if err != nil {
		t.Fatal(err)
	}
	return *captured
}

// deployment serves a catalogue's examples API where production serves it.
// alter, when set, rewrites each response body.
func deployment(t *testing.T, catalogue *conformance.Catalogue, alter func(map[string]any)) string {
	t.Helper()
	routes := http.StripPrefix("/api/conformance", catalogue.Routes())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != UserAgent {
			t.Errorf("User-Agent = %q, want the conformance client's", got)
		}
		if alter == nil {
			routes.ServeHTTP(w, r)
			return
		}
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, r)
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Error(err)
		}
		alter(body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(recorder.Code)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// buildWith is a deployment's catalogue: build commit, running a capture of
// the token that publishes at publishAfter.
func buildWith(commit string, captured conformance.CapturedExample, capturedAt, publishAfter time.Time) *conformance.Catalogue {
	catalogue := conformance.NewCatalogue(publishedRegistry(), nil, commit, nil)
	catalogue.SetArtefacts(&conformance.ArtefactSet{
		SchemaVersion: conformance.ArtefactSchemaVersion,
		Commit:        commit,
		CapturedAt:    capturedAt,
		PublishAfter:  publishAfter,
		Examples:      []conformance.CapturedExample{captured},
	})
	return catalogue
}

// The examples a deployment publishes are read back as the captures they
// are, and the build that carries them publishes the same thing, so the next
// read gets it again.
func TestReadPublishedCarriesAPublishedExampleFromBuildToBuild(t *testing.T) {
	captured := capturedToken(t)
	capturedAt := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	publishAfter := capturedAt.Add(40 * time.Minute)
	first := deployment(t, buildWith("first-build", captured, capturedAt, publishAfter), nil)

	set, skipped, err := ReadPublished(context.Background(), first, publishedRegistry())
	if err != nil || len(skipped) != 0 || len(set.Examples) != 1 {
		t.Fatalf("ReadPublished = %+v, skipped %v, %v", set, skipped, err)
	}
	if set.SchemaVersion != conformance.ArtefactSchemaVersion || set.Source != first {
		t.Fatalf("set = %+v", set)
	}
	read := set.Examples[0]
	if read.Commit != "first-build" || !read.CapturedAt.Equal(capturedAt) || !read.PublishAfter.Equal(publishAfter) {
		t.Fatalf("read = commit %q, captured %v, publish after %v", read.Commit, read.CapturedAt, read.PublishAfter)
	}
	if read.Value != captured.Value || read.Source != captured.Source || !reflect.DeepEqual(read.Verification, captured.Verification) ||
		read.Actor != captured.Actor || read.Description != captured.Description {
		t.Fatalf("read = %+v, want the capture", read)
	}
	// Every recorded exchange comes back whole.
	want, _ := json.Marshal(captured.Exchanges)
	got, _ := json.Marshal(read.Exchanges)
	if string(got) != string(want) {
		t.Fatalf("exchanges were not carried whole:\n got %s\nwant %s", got, want)
	}

	// The next build has no capture of its own and carries the set.
	next := conformance.NewCatalogue(publishedRegistry(), nil, "second-build", nil)
	if leftOut := next.SetPublishedExamples(set); len(leftOut) != 0 {
		t.Fatalf("left out: %v", leftOut)
	}
	document, known, err := next.ExampleDocument("test-token")
	if !known || err != nil || document.Status != conformance.ArtefactsPublished || document.Commit != "first-build" ||
		document.Value != captured.Value || document.RunningBuild == nil || document.RunningBuild.Commit != "second-build" ||
		document.RunningBuild.Status != conformance.ArtefactsNotCaptured {
		t.Fatalf("document = %+v, %v", document, err)
	}

	// A read of that build returns the same capture, still under the commit
	// that issued it.
	again, skipped, err := ReadPublished(context.Background(), deployment(t, next, nil), publishedRegistry())
	if err != nil || len(skipped) != 0 || len(again.Examples) != 1 {
		t.Fatalf("ReadPublished = %+v, skipped %v, %v", again, skipped, err)
	}
	if !reflect.DeepEqual(again.Examples[0], read) {
		t.Fatalf("the second read = %+v, want %+v", again.Examples[0], read)
	}
}

// A value a deployment still withholds is never read: the API does not
// return it, and the read says so.
func TestReadPublishedLeavesOutWhatIsNotPublished(t *testing.T) {
	captured := capturedToken(t)
	pending := deployment(t, buildWith("build", captured, time.Now().UTC(), time.Now().Add(time.Hour)), nil)
	set, skipped, err := ReadPublished(context.Background(), pending, publishedRegistry())
	if err != nil || len(set.Examples) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], "reports it pending") {
		t.Fatalf("ReadPublished = %+v, skipped %v, %v", set, skipped, err)
	}

	none := deployment(t, conformance.NewCatalogue(publishedRegistry(), nil, "build", nil), nil)
	set, skipped, err = ReadPublished(context.Background(), none, publishedRegistry())
	if err != nil || len(set.Examples) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], "reports it not_captured") {
		t.Fatalf("ReadPublished = %+v, skipped %v, %v", set, skipped, err)
	}
}

// A published value is carried only when it passes the capture checks again.
func TestReadPublishedRefusesAValueItCannotStandBehind(t *testing.T) {
	captured := capturedToken(t)
	capturedAt := time.Now().Add(-2 * time.Hour).UTC()
	published := func() *conformance.Catalogue {
		return buildWith("build", captured, capturedAt, capturedAt.Add(time.Minute))
	}

	for name, test := range map[string]struct {
		alter func(map[string]any)
		want  string
	}{
		"a value that is not the one its exchange carried": {
			alter: func(body map[string]any) { body["value"] = body["value"].(string) + "x" },
			want:  "the value is not in the recorded response of exchange 0",
		},
		"a verification the check does not reproduce": {
			alter: func(body map[string]any) { body["verification"].(map[string]any)["key_id"] = "another" },
			want:  "checking the value again gives verification",
		},
		"no commit": {
			alter: func(body map[string]any) { delete(body, "commit") },
			want:  "does not name the commit",
		},
	} {
		set, skipped, err := ReadPublished(context.Background(), deployment(t, published(), test.alter), publishedRegistry())
		if err != nil || len(set.Examples) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], test.want) {
			t.Fatalf("%s: ReadPublished = %+v, skipped %v, %v", name, set, skipped, err)
		}
	}

	// The registry this build carries no longer annotates every member.
	narrower := publishedRegistry()
	narrower.Examples[0].Fields = narrower.Examples[0].Fields[:2]
	set, skipped, err := ReadPublished(context.Background(), deployment(t, published(), nil), narrower)
	if err != nil || len(set.Examples) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], "no field annotates payload.sub") {
		t.Fatalf("ReadPublished = %+v, skipped %v, %v", set, skipped, err)
	}

	// A member this build's response type does not have would be dropped by
	// decoding, so the read stops instead.
	extra := deployment(t, published(), func(body map[string]any) { body["added_later"] = true })
	if _, _, err := ReadPublished(context.Background(), extra, publishedRegistry()); err == nil || !strings.Contains(err.Error(), "added_later") {
		t.Fatalf("err = %v, want the unknown member refused", err)
	}

	// A deployment that cannot be read ends the read.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	if _, _, err := ReadPublished(context.Background(), down.URL, publishedRegistry()); err == nil || !strings.Contains(err.Error(), "answered 503") {
		t.Fatalf("err = %v, want the failed request reported", err)
	}
}
