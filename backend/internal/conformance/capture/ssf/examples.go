// Package ssf captures Shared Signals Framework example messages as an Event
// Receiver obtains them: the conformance client creates a poll stream, asks
// the Transmitter to verify it, and polls for the Security Event Token.
package ssf

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

func init() {
	capture.RegisterExample("security-event-token", capture.ExampleScenario{
		Description: "The conformance client acts as an Event Receiver. It reads the Transmitter Configuration Metadata, then, with an access token for the seeded stream client, creates a stream that uses poll delivery (RFC 8936); " +
			"the token request and the stream creation are not recorded here. It asks the Transmitter to verify the stream with a state value it chose, and polls. " +
			"The poll response carries the Verification Event as a Security Event Token, and the event repeats that state. " +
			"The client then fetches the JWK Set at the metadata's jwks_uri, which holds the key that verifies the token's signature. " +
			"Afterwards it acknowledges the token, deletes the stream and revokes the access token.",
		Actor: conformance.ActorConformanceClient,
		Run:   securityEventTokenExample,
	})
}

// randomValue returns 24 random bytes, base64url-encoded.
func randomValue() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// onTheApp requires a URL the Transmitter or the stream names to be on the
// app under capture: a run never follows a URL to another host.
func onTheApp(env *capture.Env, name, value string) error {
	if !strings.HasPrefix(value, env.BaseURL+"/") {
		return fmt.Errorf("%s %q is not on %s", name, value, env.BaseURL)
	}
	return nil
}

// securityEventTokenExample captures the Security Event Token of a
// Verification Event from the poll response that delivered it.
func securityEventTokenExample(ctx context.Context, env *capture.Env) (capture.ExampleResult, error) {
	fail := func(err error) (capture.ExampleResult, error) { return capture.ExampleResult{}, err }

	// Recorded exchange 0: the Transmitter Configuration Metadata.
	r, err := openReceiver(ctx, env, true)
	if err != nil {
		return fail(err)
	}
	defer r.close()

	// Recorded exchanges 1 and 2: the Receiver asks for a Verification Event,
	// and the poll that delivers the token.
	delivered, err := r.verificationSET(false)
	if err != nil {
		return fail(err)
	}

	// The token must be what the page says it is: issued by this
	// Transmitter, keyed in the poll response by its own jti, and carrying
	// the Verification Event with the state the Receiver sent.
	claims := delivered.claims
	if claims["iss"] != env.BaseURL || claims["jti"] != delivered.jti {
		return fail(fmt.Errorf("the SET's iss %v and jti %v are not the Transmitter %q and the poll key %q", claims["iss"], claims["jti"], env.BaseURL, delivered.jti))
	}
	events := delivered.events()
	event, _ := events[verificationEvent].(map[string]any)
	if len(events) != 1 || event["state"] != delivered.state {
		return fail(fmt.Errorf("the SET does not carry one Verification Event with the state the Receiver sent"))
	}

	// Recorded exchange 3: the JWK Set that verifies the token.
	jwksRequest, err := http.NewRequest(http.MethodGet, r.jwks, nil)
	if err != nil {
		return fail(err)
	}
	jwks, err := env.Do(ctx, jwksRequest)
	if err != nil {
		return fail(err)
	}
	if jwks.Status != http.StatusOK {
		return fail(fmt.Errorf("jwks_uri answered %d %s", jwks.Status, capture.Truncate(jwks.Body)))
	}

	const pollExchange, jwksExchangeIndex = 2, 3
	jwksExchange := jwksExchangeIndex
	return capture.ExampleResult{
		Value: delivered.compact,
		Source: conformance.ExampleSource{
			Exchange: pollExchange,
			Message:  conformance.ExampleInResponse,
			Location: "the one member of sets, in the JSON body",
		},
		JWKSExchange: &jwksExchange,
	}, nil
}
