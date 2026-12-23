package mockidp

import (
	"bytes"
	"errors"
	"io"
	"strconv"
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

// RFC 8628 Section 3.2: the codes "are valid for a limited time", and
// expires_in is "The lifetime in seconds of the "device_code" and
// "user_code"". Section 3.5, expired_token: "The "device_code" has expired,
// and the device authorization session has concluded." A session is held
// until its tokens are issued or its lifetime passes, and no longer. The
// device_code carries its own expiry, so expired_token is still the answer
// when nothing is held about the session, and only for the client it was
// issued to.
func TestDeviceAuthorizationIsHeldOnlyWhileItsSessionLasts(t *testing.T) {
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := NewMockIdP(keySet)
	start := time.Unix(1_700_000_000, 0).UTC()
	held := func() int {
		if len(idp.deviceAuthByCode) != len(idp.deviceAuthByUserCode) {
			t.Fatalf("%d sessions are held by device_code and %d by user_code", len(idp.deviceAuthByCode), len(idp.deviceAuthByUserCode))
		}
		return len(idp.deviceAuthByCode)
	}
	issue := func(at time.Time) *DeviceAuthorization {
		auth, err := idp.CreateDeviceAuthorization("public-app", "openid", "", at)
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}

	// Approved and polled: the tokens are issued once and the session is gone.
	approved := issue(start)
	if err := idp.AuthorizeDeviceAuthorization(approved.UserCode, "alice", start); err != nil {
		t.Fatal(err)
	}
	if outcome, auth := idp.PollDeviceAuthorization(approved.DeviceCode, "public-app", start); outcome != DevicePollAuthorized || auth == nil || auth.UserID != "alice" {
		t.Fatalf("poll of an approved request = %s %#v", outcome, auth)
	}
	if held() != 0 {
		t.Fatalf("%d sessions are held after the tokens were issued, want 0", held())
	}
	if outcome, _ := idp.PollDeviceAuthorization(approved.DeviceCode, "public-app", start); outcome != DevicePollUnknown {
		t.Fatalf("a spent device_code polled again = %s, want %s", outcome, DevicePollUnknown)
	}

	// Denied: access_denied for the rest of the lifetime, expired_token after.
	denied := issue(start)
	if err := idp.DenyDeviceAuthorization(denied.UserCode, start); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{start, start.Add(DeviceAuthorizationTTL - time.Second)} {
		if outcome, _ := idp.PollDeviceAuthorization(denied.DeviceCode, "public-app", at); outcome != DevicePollDenied {
			t.Fatalf("poll of a denied request = %s, want %s", outcome, DevicePollDenied)
		}
	}

	// Never polled again: issuing another request after the lifetime removes
	// both, and the abandoned code is still answered expired_token.
	abandoned := issue(start)
	if held() != 2 {
		t.Fatalf("%d sessions are held within their lifetime, want 2", held())
	}
	afterLifetime := start.Add(DeviceAuthorizationTTL)
	fresh := issue(afterLifetime)
	if held() != 1 {
		t.Fatalf("%d sessions are held after the lifetime of two passed, want only the new one", held())
	}
	muchLater := afterLifetime.Add(24 * time.Hour)
	for name, code := range map[string]string{"abandoned": abandoned.DeviceCode, "denied": denied.DeviceCode, "spent": approved.DeviceCode} {
		if outcome, _ := idp.PollDeviceAuthorization(code, "public-app", muchLater); outcome != DevicePollExpired {
			t.Errorf("%s device_code polled after its lifetime = %s, want %s", name, outcome, DevicePollExpired)
		}
	}
	if outcome, _ := idp.PollDeviceAuthorization(abandoned.DeviceCode, "demo-app", muchLater); outcome != DevicePollUnknown {
		t.Errorf("an expired device_code presented by another client = %s, want %s", outcome, DevicePollUnknown)
	}

	// A poll after the lifetime removes the session it finds.
	if outcome, _ := idp.PollDeviceAuthorization(fresh.DeviceCode, "public-app", muchLater); outcome != DevicePollExpired {
		t.Fatalf("poll after the lifetime = %s, want %s", outcome, DevicePollExpired)
	}
	if held() != 0 {
		t.Fatalf("%d sessions are held after an expired_token answer, want 0", held())
	}
}

// The expiry and the client a device_code carries are authenticated: a code
// with either changed, or one this authorization server did not issue, names
// no session and is never answered expired_token.
func TestDeviceCodeExpiryCannotBeChanged(t *testing.T) {
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := NewMockIdP(keySet)
	start := time.Unix(1_700_000_000, 0).UTC()
	auth, err := idp.CreateDeviceAuthorization("public-app", "openid", "", start)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(auth.DeviceCode, ".")
	if len(parts) != 3 {
		t.Fatalf("device_code has %d parts, want the code, its expiry and a MAC", len(parts))
	}
	later := strconv.FormatInt(start.Add(2*DeviceAuthorizationTTL).Unix(), 10)
	earlier := strconv.FormatInt(start.Add(-time.Hour).Unix(), 10)
	forged := map[string]string{
		"a later expiry":    parts[0] + "." + later + "." + parts[2],
		"an earlier expiry": parts[0] + "." + earlier + "." + parts[2],
		"no MAC":            parts[0] + "." + parts[1],
		"an empty MAC":      parts[0] + "." + parts[1] + ".",
		"another code":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA." + parts[1] + "." + parts[2],
		"not a device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
	}
	for name, code := range forged {
		for _, at := range []time.Time{start, start.Add(DeviceAuthorizationTTL)} {
			if outcome, _ := idp.PollDeviceAuthorization(code, "public-app", at); outcome != DevicePollUnknown {
				t.Errorf("device_code with %s = %s, want %s", name, outcome, DevicePollUnknown)
			}
		}
	}
	if outcome, _ := idp.PollDeviceAuthorization(auth.DeviceCode, "public-app", start); outcome != DevicePollPending {
		t.Fatalf("the issued device_code = %s, want %s", outcome, DevicePollPending)
	}

	// expires_in has passed in full before the session ends, whatever fraction
	// of a second it was issued on.
	offSecond := start.Add(700 * time.Millisecond)
	fractional, err := idp.CreateDeviceAuthorization("public-app", "openid", "", offSecond)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, _ := idp.PollDeviceAuthorization(fractional.DeviceCode, "public-app", offSecond.Add(DeviceAuthorizationTTL-time.Millisecond)); outcome != DevicePollPending {
		t.Errorf("poll a millisecond before expires_in has passed = %s, want %s", outcome, DevicePollPending)
	}
}
