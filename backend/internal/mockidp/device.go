package mockidp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// DeviceCodeGrantType is the RFC 8628 Section 3.4 grant_type value.
const DeviceCodeGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// DeviceAuthorizationTTL is the lifetime of device_code and user_code
// (RFC 8628 Section 3.2 expires_in). The RFC example uses 1800 seconds.
const DeviceAuthorizationTTL = 1800 * time.Second

// DeviceAuthorizationInterval is the default polling interval (RFC 8628
// Section 3.2: clients MUST use 5 if none is provided).
const DeviceAuthorizationInterval = 5 * time.Second

// deviceUserCodeAlphabet is the RFC 8628 Section 6.1 base-20 charset:
// "BCDFGHJKLMNPQRSTVWXZ". Eight characters yield roughly 34.5 bits of entropy.
const deviceUserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

const maxUserCodeFailures = 5

// DeviceAuthorizationStatus is the RFC 8628 polling/authorization state.
type DeviceAuthorizationStatus string

const (
	DeviceAuthPending    DeviceAuthorizationStatus = "pending"
	DeviceAuthAuthorized DeviceAuthorizationStatus = "authorized"
	DeviceAuthDenied     DeviceAuthorizationStatus = "denied"
)

// DeviceAuthorization is one device authorization session of RFC 8628. It is
// held from the device authorization response until tokens are issued for it
// or its codes reach the end of their lifetime, whichever is first.
type DeviceAuthorization struct {
	DeviceCode     string
	UserCode       string
	ClientID       string
	Scope          string
	Interval       time.Duration
	ExpiresAt      time.Time
	CreatedAt      time.Time
	LastPollAt     time.Time
	Status         DeviceAuthorizationStatus
	UserID         string
	SessionID      string
	FailedAttempts int
}

// DevicePollOutcome is the RFC 8628 Section 3.5 result of a token poll.
type DevicePollOutcome string

const (
	DevicePollUnknown    DevicePollOutcome = "unknown"
	DevicePollPending    DevicePollOutcome = "authorization_pending"
	DevicePollSlowDown   DevicePollOutcome = "slow_down"
	DevicePollDenied     DevicePollOutcome = "access_denied"
	DevicePollExpired    DevicePollOutcome = "expired_token"
	DevicePollAuthorized DevicePollOutcome = "authorized"
)

// CreateDeviceAuthorization issues a device_code and user_code pair
// (RFC 8628 Sections 3.1 and 3.2). The codes "are valid for a limited time",
// and expires_in is "The lifetime in seconds of the "device_code" and
// "user_code"" (Section 3.2), so a session whose lifetime has passed is no
// longer held: issuing a new one removes those.
func (idp *MockIdP) CreateDeviceAuthorization(clientID, scope, sessionID string, now time.Time) (*DeviceAuthorization, error) {
	if clientID == "" {
		return nil, errors.New("client_id is required")
	}
	// A device_code carries its expiry in whole seconds. The session ends on
	// that second, never before expires_in has passed.
	expiresAt := now.Add(DeviceAuthorizationTTL).Truncate(time.Second)
	if expiresAt.Before(now.Add(DeviceAuthorizationTTL)) {
		expiresAt = expiresAt.Add(time.Second)
	}

	idp.mu.Lock()
	defer idp.mu.Unlock()
	for deviceCode, held := range idp.deviceAuthByCode {
		if !now.Before(held.ExpiresAt) {
			idp.removeDeviceAuthorizationLocked(deviceCode)
		}
	}

	if idp.deviceCodeKey == nil {
		key := make([]byte, sha256.Size)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		idp.deviceCodeKey = key
	}
	deviceCode, err := idp.newDeviceCodeLocked(clientID, expiresAt)
	if err != nil {
		return nil, err
	}
	userCode := ""
	for attempt := 0; attempt < 8 && userCode == ""; attempt++ {
		candidate, err := newDeviceUserCode(rand.Reader)
		if err != nil {
			return nil, err
		}
		if _, taken := idp.deviceAuthByUserCode[normalizeUserCode(candidate)]; !taken {
			userCode = candidate
		}
	}
	if userCode == "" {
		return nil, errors.New("no unused user_code could be drawn")
	}

	auth := &DeviceAuthorization{
		DeviceCode: deviceCode,
		UserCode:   userCode,
		ClientID:   clientID,
		Scope:      scope,
		Interval:   DeviceAuthorizationInterval,
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
		Status:     DeviceAuthPending,
		SessionID:  sessionID,
	}
	idp.deviceAuthByCode[auth.DeviceCode] = auth
	idp.deviceAuthByUserCode[normalizeUserCode(auth.UserCode)] = auth
	return auth, nil
}

// removeDeviceAuthorizationLocked stops holding the session of deviceCode. The
// caller must hold idp.mu.
func (idp *MockIdP) removeDeviceAuthorizationLocked(deviceCode string) {
	auth, held := idp.deviceAuthByCode[deviceCode]
	if !held {
		return
	}
	delete(idp.deviceAuthByCode, deviceCode)
	if userCode := normalizeUserCode(auth.UserCode); idp.deviceAuthByUserCode[userCode] == auth {
		delete(idp.deviceAuthByUserCode, userCode)
	}
}

// LookupDeviceAuthorizationByUserCode finds a pending device authorization
// by the end-user code (RFC 8628 Section 3.3). Failed lookups increment a
// per-code counter used for the Section 5.1 brute-force mitigation.
func (idp *MockIdP) LookupDeviceAuthorizationByUserCode(userCode string, now time.Time) (*DeviceAuthorization, bool) {
	normalized := normalizeUserCode(userCode)
	idp.mu.Lock()
	defer idp.mu.Unlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	if !exists || auth == nil {
		return nil, false
	}
	if !now.Before(auth.ExpiresAt) || auth.Status != DeviceAuthPending {
		auth.FailedAttempts++
		return nil, false
	}
	if auth.FailedAttempts >= maxUserCodeFailures {
		return nil, false
	}
	return auth, true
}

// PeekDeviceAuthorizationByUserCode returns a copy of the pending device authorization
func (idp *MockIdP) PeekDeviceAuthorizationByUserCode(userCode string) *DeviceAuthorization {
	normalized := normalizeUserCode(userCode)
	idp.mu.RLock()
	defer idp.mu.RUnlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	if !exists || auth == nil {
		return nil
	}
	copy := *auth
	return &copy
}

// RecordUserCodeFailure records an unsuccessful user_code interaction
// (RFC 8628 Section 5.1).
func (idp *MockIdP) RecordUserCodeFailure(userCode string) int {
	normalized := normalizeUserCode(userCode)
	idp.mu.Lock()
	defer idp.mu.Unlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	if !exists || auth == nil {
		return 0
	}
	auth.FailedAttempts++
	return auth.FailedAttempts
}

// AdmitUserCodeAttempt applies the rate limit of RFC 8628 Section 5.1 to one
// attempt at a user_code from source: "it is recommended that the server
// rate-limit user code attempts". A source has maxUserCodeFailures attempts
// that name no pending device authorization in any DeviceAuthorizationTTL,
// the figure the section works out for a code of this size: "the rate-limiting
// interval and validity period would need to only allow 5 attempts in order to
// get the same 2^-32 probability of success by random guessing". Once they are
// spent, every attempt from the source is refused, a correct one included,
// until the oldest of them is a validity period old; retryAfter is how long
// that is. An attempt is forgotten when it is a validity period old, so
// nothing is kept about a source that has stopped guessing.
func (idp *MockIdP) AdmitUserCodeAttempt(source, userCode string, now time.Time) (retryAfter time.Duration, admitted bool) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	cutoff := now.Add(-DeviceAuthorizationTTL)
	for key, misses := range idp.userCodeMisses {
		kept := misses[:0]
		for _, at := range misses {
			if at.After(cutoff) {
				kept = append(kept, at)
			}
		}
		if len(kept) == 0 {
			delete(idp.userCodeMisses, key)
			continue
		}
		idp.userCodeMisses[key] = kept
	}

	misses := idp.userCodeMisses[source]
	if len(misses) >= maxUserCodeFailures {
		return misses[0].Add(DeviceAuthorizationTTL).Sub(now), false
	}
	auth := idp.deviceAuthByUserCode[normalizeUserCode(userCode)]
	if auth == nil || auth.Status != DeviceAuthPending || !now.Before(auth.ExpiresAt) {
		idp.userCodeMisses[source] = append(misses, now)
	}
	return 0, true
}

// UserCodeLocked reports whether a user_code has exceeded the brute-force budget.
func (idp *MockIdP) UserCodeLocked(userCode string) bool {
	normalized := normalizeUserCode(userCode)
	idp.mu.RLock()
	defer idp.mu.RUnlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	return exists && auth != nil && auth.FailedAttempts >= maxUserCodeFailures
}

// AuthorizeDeviceAuthorization records end-user approval (RFC 8628 Section 3.3).
func (idp *MockIdP) AuthorizeDeviceAuthorization(userCode, userID string, now time.Time) error {
	normalized := normalizeUserCode(userCode)
	idp.mu.Lock()
	defer idp.mu.Unlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	if !exists || auth == nil {
		return errors.New("unknown user_code")
	}
	if !now.Before(auth.ExpiresAt) {
		return errors.New("expired user_code")
	}
	if auth.Status != DeviceAuthPending {
		return errors.New("user_code already used")
	}
	if auth.FailedAttempts >= maxUserCodeFailures {
		return errors.New("user_code locked")
	}
	auth.Status = DeviceAuthAuthorized
	auth.UserID = userID
	return nil
}

// DenyDeviceAuthorization records end-user denial (RFC 8628 Section 3.5 access_denied).
func (idp *MockIdP) DenyDeviceAuthorization(userCode string, now time.Time) error {
	normalized := normalizeUserCode(userCode)
	idp.mu.Lock()
	defer idp.mu.Unlock()
	auth, exists := idp.deviceAuthByUserCode[normalized]
	if !exists || auth == nil {
		return errors.New("unknown user_code")
	}
	if !now.Before(auth.ExpiresAt) {
		return errors.New("expired user_code")
	}
	if auth.Status != DeviceAuthPending {
		return errors.New("user_code already used")
	}
	auth.Status = DeviceAuthDenied
	return nil
}

// PollDeviceAuthorization evaluates a token-endpoint poll (RFC 8628 Section
// 3.5) for the client that presents deviceCode.
//
// expired_token means "The "device_code" has expired, and the device
// authorization session has concluded." That is read from the device_code
// itself, which carries its expiry, so it is the answer for as long as the
// code is presented and nothing has to be held about a concluded session.
//
// A poll that finds the request approved ends the session: the device_code is
// spent and its session is removed, so presenting it again is answered as any
// device_code that names no session is.
func (idp *MockIdP) PollDeviceAuthorization(deviceCode, clientID string, now time.Time) (DevicePollOutcome, *DeviceAuthorization) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	expiresAt, issued := idp.deviceCodeExpiryLocked(deviceCode, clientID)
	if !issued {
		return DevicePollUnknown, nil
	}
	if !now.Before(expiresAt) {
		idp.removeDeviceAuthorizationLocked(deviceCode)
		return DevicePollExpired, nil
	}
	auth, held := idp.deviceAuthByCode[deviceCode]
	if !held {
		return DevicePollUnknown, nil
	}
	switch auth.Status {
	case DeviceAuthDenied:
		return DevicePollDenied, auth
	case DeviceAuthAuthorized:
		idp.removeDeviceAuthorizationLocked(deviceCode)
		return DevicePollAuthorized, auth
	case DeviceAuthPending:
		if !auth.LastPollAt.IsZero() && now.Sub(auth.LastPollAt) < auth.Interval {
			auth.Interval += 5 * time.Second
			auth.LastPollAt = now
			copy := *auth
			return DevicePollSlowDown, &copy
		}
		auth.LastPollAt = now
		copy := *auth
		return DevicePollPending, &copy
	default:
		return DevicePollUnknown, nil
	}
}

// newDeviceCodeLocked mints a device_code for clientID that expires at
// expiresAt: 32 random bytes (RFC 8628 Section 5.2: "a very high entropy code
// SHOULD be used"), the expiry in seconds, and a MAC over both and the
// client_id. The MAC is what lets the token endpoint answer expired_token from
// the code alone, and only to the client the code was issued to. The caller
// must hold idp.mu.
func (idp *MockIdP) newDeviceCodeLocked(clientID string, expiresAt time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(raw) + "." + strconv.FormatInt(expiresAt.Unix(), 10)
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(idp.deviceCodeMACLocked(unsigned, clientID)), nil
}

// deviceCodeExpiryLocked returns the expiry deviceCode carries, if this
// authorization server issued it to clientID. The caller must hold idp.mu.
func (idp *MockIdP) deviceCodeExpiryLocked(deviceCode, clientID string) (time.Time, bool) {
	if idp.deviceCodeKey == nil {
		return time.Time{}, false
	}
	separator := strings.LastIndexByte(deviceCode, '.')
	if separator < 0 {
		return time.Time{}, false
	}
	unsigned := deviceCode[:separator]
	mac, err := base64.RawURLEncoding.DecodeString(deviceCode[separator+1:])
	if err != nil || !hmac.Equal(mac, idp.deviceCodeMACLocked(unsigned, clientID)) {
		return time.Time{}, false
	}
	_, seconds, found := strings.Cut(unsigned, ".")
	if !found {
		return time.Time{}, false
	}
	expiry, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(expiry, 0), true
}

func (idp *MockIdP) deviceCodeMACLocked(unsigned, clientID string) []byte {
	mac := hmac.New(sha256.New, idp.deviceCodeKey)
	mac.Write([]byte(unsigned))
	mac.Write([]byte{0})
	mac.Write([]byte(clientID))
	return mac.Sum(nil)
}

// newDeviceUserCode draws the eight characters of a user_code from random,
// each character of deviceUserCodeAlphabet with the same probability, which is
// what gives the code the entropy RFC 8628 Section 5.1 counts on. A byte has
// 256 values and the alphabet 20 characters, so a byte of 240 or more is
// discarded and drawn again: reduced modulo 20 it would make the first 16
// characters more likely than the last four.
func newDeviceUserCode(random io.Reader) (string, error) {
	const characters = 8
	unbiased := 256 - 256%len(deviceUserCodeAlphabet)
	out := make([]byte, 0, characters+1)
	draw := make([]byte, 1)
	for len(out) < characters+1 {
		if _, err := io.ReadFull(random, draw); err != nil {
			return "", err
		}
		if int(draw[0]) >= unbiased {
			continue
		}
		if len(out) == characters/2 {
			out = append(out, '-')
		}
		out = append(out, deviceUserCodeAlphabet[int(draw[0])%len(deviceUserCodeAlphabet)])
	}
	return string(out), nil
}

func normalizeUserCode(input string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(input))
	var b strings.Builder
	for _, r := range trimmed {
		if r == '-' || r == ' ' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
