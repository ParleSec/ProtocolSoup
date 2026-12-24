package lookingglass

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	engine := NewEngine()
	t.Cleanup(engine.Stop)
	return engine
}

func TestSessionOwnerCapabilityAuthorizesOnlyItsSession(t *testing.T) {
	engine := newTestEngine(t)
	first, firstToken, err := engine.CreateSession("oauth2", "client_credentials")
	if err != nil {
		t.Fatal(err)
	}
	second, secondToken, err := engine.CreateSession("oauth2", "client_credentials")
	if err != nil {
		t.Fatal(err)
	}

	if _, authorized := engine.AuthorizeOwner(first.ID, firstToken); !authorized {
		t.Fatal("first owner capability was rejected")
	}
	if _, authorized := engine.AuthorizeOwner(first.ID, secondToken); authorized {
		t.Fatal("another session's owner capability was accepted")
	}
	if _, authorized := engine.AuthorizeOwner(second.ID, firstToken); authorized {
		t.Fatal("owner capability crossed session boundary")
	}
	if _, authorized := engine.AuthorizeOwner(first.ID, ""); authorized {
		t.Fatal("empty owner capability was accepted")
	}
}

func TestPrivateKeyJWTRegistrationClaimIsAtomicAndOneShot(t *testing.T) {
	engine := newTestEngine(t)
	session, ownerToken, err := engine.CreateSession("oauth2", "client_credentials")
	if err != nil {
		t.Fatal(err)
	}

	var accepted atomic.Int32
	var conflicts atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			claimErr := engine.ClaimPrivateKeyJWTRegistration(session.ID, ownerToken)
			switch {
			case claimErr == nil:
				accepted.Add(1)
			case errors.Is(claimErr, ErrPrivateKeyJWTAlreadyRegistered):
				conflicts.Add(1)
			default:
				t.Errorf("unexpected claim error: %v", claimErr)
			}
		}()
	}
	wait.Wait()
	if accepted.Load() != 1 || conflicts.Load() != 31 {
		t.Fatalf("accepted = %d, conflicts = %d", accepted.Load(), conflicts.Load())
	}
}

func TestPrivateKeyJWTRegistrationRequiresActiveMatchingSession(t *testing.T) {
	engine := newTestEngine(t)
	wrongFlow, wrongFlowToken, err := engine.CreateSession("oauth2", "authorization_code")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.ClaimPrivateKeyJWTRegistration(wrongFlow.ID, wrongFlowToken); !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("wrong-flow error = %v", err)
	}

	inactive, inactiveToken, err := engine.CreateSession("oauth2", "client_credentials")
	if err != nil {
		t.Fatal(err)
	}
	inactive.mu.Lock()
	inactive.State = SessionStateComplete
	inactive.mu.Unlock()
	if err := engine.ClaimPrivateKeyJWTRegistration(inactive.ID, inactiveToken); !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("inactive-session error = %v", err)
	}
	if err := engine.ClaimPrivateKeyJWTRegistration(inactive.ID, "wrong"); !errors.Is(err, ErrSessionOwnerUnauthorized) {
		t.Fatalf("wrong-owner error = %v", err)
	}
}

// The token inspector verifies a signature with the key of the key set's JWK
// Set that the token's kid names (RFC 7515 Section 4.1.4: "When used with a
// JWK, the "kid" value is used to match a JWK "kid" parameter value."), so a
// token signed before a key rotation still shows as validly signed, and a
// token that names no key of the set does not.
func TestDecodeTokenVerifiesWithTheKeyTheKidNames(t *testing.T) {
	// A key set holds a retired key for the longest lifetime declared for
	// what it signs. Nothing in this package signs, so the test declares the
	// lifetime of the ID Tokens it creates.
	crypto.DeclareSignedLifetime("ID Token of the token inspector test", time.Hour)
	engine := newTestEngine(t)
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	otherKeys, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idToken := func(keys *crypto.KeySet) string {
		t.Helper()
		token, err := crypto.NewJWTService(keys, "https://op.example").CreateIDToken("alice", "client-1", "", time.Now(), time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	before := idToken(keySet)
	if err := keySet.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	for name, tc := range map[string]struct {
		token string
		valid bool
	}{
		"signed before the rotation":     {before, true},
		"signed after the rotation":      {idToken(keySet), true},
		"signed by a key of another set": {idToken(otherKeys), false},
	} {
		t.Run(name, func(t *testing.T) {
			inspection, err := engine.DecodeToken(tc.token, keySet)
			if err != nil {
				t.Fatal(err)
			}
			if inspection.SignatureValid != tc.valid {
				t.Fatalf("signature_valid = %v, want %v", inspection.SignatureValid, tc.valid)
			}
			if inspection.Algorithm != "RS256" {
				t.Fatalf("algorithm = %q, want the alg of the JOSE Header, RS256", inspection.Algorithm)
			}
		})
	}
}
