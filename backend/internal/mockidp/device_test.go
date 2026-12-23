package mockidp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// RFC 8628 Section 5.1: "The user code SHOULD have enough entropy that, when
// combined with rate-limiting and other mitigations, a brute-force attack
// becomes infeasible." The entropy of eight base-20 characters is only there
// when each character is as likely as the next, so every character has to be
// drawn by the same number of byte values. Given each byte value once, 240 of
// the 256 are used and each of the 20 characters comes out 12 times.
func TestDeviceUserCodeDrawsEveryCharacterWithTheSameProbability(t *testing.T) {
	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	random := bytes.NewReader(every)

	drawn := make(map[rune]int)
	codes := 0
	for {
		code, err := newDeviceUserCode(random)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 9 || code[4] != '-' {
			t.Fatalf("user_code %q is not four characters, a dash and four characters", code)
		}
		codes++
		for _, character := range strings.ReplaceAll(code, "-", "") {
			drawn[character]++
		}
	}
	if codes != 30 {
		t.Fatalf("256 byte values made %d user codes, want 30 from the 240 that are used", codes)
	}
	for _, character := range deviceUserCodeAlphabet {
		if drawn[character] != 12 {
			t.Errorf("%q is drawn by %d byte values, want 12", character, drawn[character])
		}
	}
}

// RFC 8628 Section 5.1: "Therefore, it is recommended that the server
// rate-limit user code attempts." And, for a code of this size: "the
// rate-limiting interval and validity period would need to only allow 5
// attempts in order to get the same 2^-32 probability of success by random
// guessing." A source has five attempts that name no pending user_code in any
// validity period. After that every attempt from it is refused, a correct one
// included, and another source is not affected.
func TestUserCodeAttemptsAreLimitedPerSourceOverTheValidityPeriod(t *testing.T) {
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := NewMockIdP(keySet)
	start := time.Unix(1_700_000_000, 0).UTC()
	pending, err := idp.CreateDeviceAuthorization("public-app", "openid", "", start)
	if err != nil {
		t.Fatal(err)
	}
	const guesser, owner = "198.51.100.7", "203.0.113.10"

	// Attempts at the pending user_code are not counted, however many.
	for i := 0; i < maxUserCodeFailures+1; i++ {
		if _, admitted := idp.AdmitUserCodeAttempt(owner, pending.UserCode, start); !admitted {
			t.Fatalf("attempt %d at the pending user_code was refused", i+1)
		}
	}

	for i := 0; i < maxUserCodeFailures; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		if _, admitted := idp.AdmitUserCodeAttempt(guesser, "BBBB-BBBB", at); !admitted {
			t.Fatalf("wrong attempt %d was refused, want %d admitted", i+1, maxUserCodeFailures)
		}
	}

	sixth := start.Add(10 * time.Minute)
	retryAfter, admitted := idp.AdmitUserCodeAttempt(guesser, "CCCC-CCCC", sixth)
	if admitted {
		t.Fatalf("wrong attempt %d was admitted", maxUserCodeFailures+1)
	}
	if want := DeviceAuthorizationTTL - 10*time.Minute; retryAfter != want {
		t.Errorf("retryAfter = %s, want %s: until the first attempt is a validity period old", retryAfter, want)
	}
	if _, admitted := idp.AdmitUserCodeAttempt(guesser, pending.UserCode, sixth); admitted {
		t.Error("the pending user_code was admitted from a source that has spent its attempts")
	}
	if _, admitted := idp.AdmitUserCodeAttempt(owner, pending.UserCode, sixth); !admitted {
		t.Error("another source was refused")
	}

	// When the first wrong attempt is a validity period old, one more is
	// admitted: never more than five in any validity period.
	firstExpired := start.Add(DeviceAuthorizationTTL)
	if _, admitted := idp.AdmitUserCodeAttempt(guesser, "DDDD-DDDD", firstExpired); !admitted {
		t.Fatal("an attempt was refused after the first wrong attempt left the validity period")
	}
	if _, admitted := idp.AdmitUserCodeAttempt(guesser, "FFFF-FFFF", firstExpired); admitted {
		t.Fatal("a sixth wrong attempt inside one validity period was admitted")
	}

	// Nothing is kept about a source once its attempts are a validity period old.
	later := firstExpired.Add(DeviceAuthorizationTTL)
	if _, admitted := idp.AdmitUserCodeAttempt(owner, "GGGG-GGGG", later); !admitted {
		t.Fatal("a first wrong attempt from another source was refused")
	}
	if _, kept := idp.userCodeMisses[guesser]; kept {
		t.Errorf("attempts of %s are still held a validity period after its last one", guesser)
	}
	if len(idp.userCodeMisses) != 1 {
		t.Errorf("%d sources are held, want only the one that just made a wrong attempt", len(idp.userCodeMisses))
	}
}
