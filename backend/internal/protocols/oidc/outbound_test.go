package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// A URL a client supplies is fetched only from a public address.
func TestOutboundFetchBlocksNonPublicAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.8.8.8", "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fd00::1", "fdaa::3", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
		"64:ff9b::a00:1", "2001:db8::1",
	}
	for _, address := range blocked {
		if !isBlockedOutboundAddress(net.ParseIP(address)) {
			t.Errorf("%s must be refused", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedOutboundAddress(net.ParseIP(address)) {
			t.Errorf("%s is a public address and must be allowed", address)
		}
	}
	if !isBlockedOutboundAddress(nil) {
		t.Error("an address that cannot be parsed must be refused")
	}
}

// loopbackListener listens on a loopback address and counts the TCP
// connections it accepts, closing each at once. A fetch that is refused
// before it dials leaves the count at zero; one that dials is counted before
// its TLS handshake can fail, because the client waits for the close.
func loopbackListener(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	connections := &atomic.Int32{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	return "https://" + listener.Addr().String(), connections
}

func TestRequestURIAndSectorIdentifierAreNeverFetchedFromALoopbackAddress(t *testing.T) {
	origin, connections := loopbackListener(t)
	target, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := guardedHTTPSGet("request_uri", target, "", 1024, 1); !errors.Is(err, errBlockedOutboundAddress) {
		t.Errorf("guardedHTTPSGet: err = %v, want the blocked address error", err)
	}
	p := newTestPlugin(t)
	if _, err := p.fetchRequestObject(origin + "/request.jwt#hash"); !errors.Is(err, errBlockedOutboundAddress) {
		t.Errorf("fetchRequestObject: err = %v, want the blocked address error", err)
	}
	if _, err := fetchSectorIdentifierDocument(origin + "/sector.json"); !errors.Is(err, errBlockedOutboundAddress) {
		t.Errorf("fetchSectorIdentifierDocument: err = %v, want the blocked address error", err)
	}
	// The dial is guarded as well as the lookup before it, for a name that
	// resolves to a public address first and a private one afterwards.
	if _, err := secureOutboundDialContext(t.Context(), "tcp", target.Host); !errors.Is(err, errBlockedOutboundAddress) {
		t.Errorf("secureOutboundDialContext: err = %v, want the blocked address error", err)
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("the loopback listener accepted %d connections, want none", got)
	}

	for _, raw := range []string{"http://rp.example/request.jwt", "https://user:pass@rp.example/request.jwt", "https:///request.jwt"} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guardedHTTPSGet("request_uri", parsed, "", 1024, 1); err == nil {
			t.Errorf("%s must be refused before any lookup", raw)
		}
	}
}

func signedRequestObject(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// OpenID Connect Core 1.0 Section 6.3.2: "The signature MUST be validated
// against the appropriate key for that client_id and algorithm." The key
// comes from the client's registration, and a jwks_uri is read only through
// the resolver that refuses non-public destinations.
func TestSignedRequestObjectIsVerifiedWithTheClientsRegisteredKey(t *testing.T) {
	p := newTestPlugin(t)
	p.oauth2Plugin = oauth2.NewPlugin()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{"client_id": "rp", "iss": "rp", "aud": p.mockIdP.GetIssuer(), "scope": "openid"}
	registered := &models.Client{
		ID:                      "rp",
		RequestObjectSigningAlg: "RS256",
		JWKS:                    &crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}},
	}

	got, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "rp-key-1", claims), registered)
	if err != nil || got["scope"] != "openid" {
		t.Fatalf("signed with the registered key: claims = %v, err = %v", got, err)
	}
	if _, err := p.verifyRequestObjectJWT(signedRequestObject(t, other, "rp-key-1", claims), registered); err == nil {
		t.Error("a Request Object signed with another key must be refused")
	}
	if _, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "unregistered", claims), registered); err == nil {
		t.Error("a kid the client did not register must be refused")
	}

	// Section 10.1: "If there are multiple keys in the referenced JWK Set
	// document, a kid value MUST be provided in the JOSE Header."
	twoKeys := &models.Client{
		ID:                      "rp",
		RequestObjectSigningAlg: "RS256",
		JWKS: &crypto.JWKS{Keys: []crypto.JWK{
			crypto.JWKFromRSAPublicKey(&other.PublicKey, "rp-key-0"),
			crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1"),
		}},
	}
	if _, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "", claims), twoKeys); err == nil {
		t.Error("two registered keys and no kid must be refused")
	}

	// A jwks_uri on a loopback address is never connected to.
	origin, connections := loopbackListener(t)
	byReference := &models.Client{ID: "rp", RequestObjectSigningAlg: "RS256", JWKSURI: origin + "/jwks.json"}
	if _, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "rp-key-1", claims), byReference); err == nil {
		t.Error("a client whose jwks_uri is a loopback address has no key to verify a Request Object")
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("the loopback jwks_uri accepted %d connections, want none", got)
	}

	p.oauth2Plugin = nil
	if _, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "rp-key-1", claims), registered); err == nil {
		t.Error("without a key resolver a signed Request Object must be refused, not accepted unverified")
	}
}
