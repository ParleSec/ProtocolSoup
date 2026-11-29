package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
)

// A deploy replaces the image, and with it the artefact set the image
// carried, so the new build has no example value until its own capture is
// taken and every token in it has expired. ReadPublished copies the values
// the running deployment already publishes, which are public and whose tokens
// are spent, so the next image can keep showing them under the commit that
// issued them. It never reads a value that deployment still withholds: the
// examples API does not return one.

// maxPublishedExampleBytes bounds one example response read from a deployment.
const maxPublishedExampleBytes = 16 << 20

// ReadPublished asks the deployment at baseURL for each example in registry
// and returns the ones it publishes now. A value is kept only when it passes,
// against its own exchanges and this build's registry, the checks a capture
// run makes before recording one (checkExample), and they yield the
// verification the deployment reported. skipped says, per example left out,
// why. A request that fails ends the read: a partial set would look like a
// deployment that publishes less than it does.
func ReadPublished(ctx context.Context, baseURL string, registry conformance.Registry) (set *conformance.PublishedExampleSet, skipped []string, err error) {
	set = &conformance.PublishedExampleSet{
		SchemaVersion: conformance.ArtefactSchemaVersion,
		Source:        baseURL,
		ReadAt:        time.Now().UTC(),
		Examples:      []conformance.PublishedExample{},
	}
	client := &http.Client{Timeout: 60 * time.Second}
	for _, definition := range registry.Examples {
		document, err := publishedDocument(ctx, client, baseURL, definition.ID)
		if err != nil {
			return nil, skipped, err
		}
		if document.Status != conformance.ArtefactsPublished {
			skipped = append(skipped, fmt.Sprintf("example %s: %s reports it %s", definition.ID, baseURL, document.Status))
			continue
		}
		published, err := publishedExample(definition, document)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("example %s: %v", definition.ID, err))
			continue
		}
		set.Examples = append(set.Examples, published)
	}
	return set, skipped, nil
}

// publishedDocument fetches one example from a deployment's examples API. A
// member this build's response type does not have is an error: decoding
// would drop it, and a recorded exchange is kept whole or not at all.
func publishedDocument(ctx context.Context, client *http.Client, baseURL, id string) (conformance.ExampleResponse, error) {
	var document conformance.ExampleResponse
	target := baseURL + "/api/conformance/examples/" + id
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return document, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return document, fmt.Errorf("GET %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublishedExampleBytes+1))
	if err != nil {
		return document, fmt.Errorf("GET %s: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return document, fmt.Errorf("GET %s answered %d", target, resp.StatusCode)
	}
	if len(body) > maxPublishedExampleBytes {
		return document, fmt.Errorf("GET %s answered more than %d bytes", target, maxPublishedExampleBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return document, fmt.Errorf("parse %s: %w", target, err)
	}
	return document, nil
}

// publishedExample rebuilds the captured example behind a published response
// and re-runs the capture checks on it.
func publishedExample(definition conformance.Example, document conformance.ExampleResponse) (conformance.PublishedExample, error) {
	var none conformance.PublishedExample
	if document.Source == nil || document.Verification == nil {
		return none, fmt.Errorf("the response does not say where the value was or how it was verified")
	}
	if document.Commit == "" {
		return none, fmt.Errorf("the response does not name the commit the value was captured from")
	}
	capturedAt, err := time.Parse(time.RFC3339, document.CapturedAt)
	if err != nil {
		return none, fmt.Errorf("captured_at: %w", err)
	}
	publishAfter, err := time.Parse(time.RFC3339, document.PublishAfter)
	if err != nil {
		return none, fmt.Errorf("publish_after: %w", err)
	}
	recorded := *document.Verification
	verification, err := checkExample(definition, ExampleResult{
		Value:           document.Value,
		Source:          *document.Source,
		JWKSExchange:    recorded.JWKSExchange,
		IssuerMember:    recorded.IssuerMember,
		Issuer:          recorded.Issuer,
		CreatedExchange: recorded.CreatedExchange,
	}, document.Exchanges)
	if err != nil {
		return none, err
	}
	if !reflect.DeepEqual(verification, recorded) {
		got, _ := json.Marshal(verification)
		want, _ := json.Marshal(recorded)
		return none, fmt.Errorf("checking the value again gives verification %s, not the %s the response reports", got, want)
	}
	return conformance.PublishedExample{
		Commit:     document.Commit,
		CapturedAt: capturedAt.UTC(),
		CapturedExample: conformance.CapturedExample{
			ID:           definition.ID,
			Actor:        document.Actor,
			Description:  document.Description,
			Value:        document.Value,
			Source:       *document.Source,
			Verification: recorded,
			Exchanges:    document.Exchanges,
			PublishAfter: publishAfter.UTC(),
		},
	}, nil
}
