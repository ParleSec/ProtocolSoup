package crypto

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLoadOrCreateKeySetIsStableAcrossReload encodes the normative requirement
// that a certified OP keeps stable signing keys across restarts (OpenID Connect
// Core 1.0 Section 10.1.1). LoadOrCreateKeySet against the same directory must
// return identical key IDs and key material on the second call.
func TestLoadOrCreateKeySetIsStableAcrossReload(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateKeySet: %v", err)
	}
	second, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateKeySet: %v", err)
	}

	if first.RSAKeyID() != second.RSAKeyID() {
		t.Fatalf("RSA kid changed across reload: %s vs %s", first.RSAKeyID(), second.RSAKeyID())
	}
	if first.ECKeyID() != second.ECKeyID() {
		t.Fatalf("EC kid changed across reload: %s vs %s", first.ECKeyID(), second.ECKeyID())
	}
	if first.Ed25519KeyID() != second.Ed25519KeyID() {
		t.Fatalf("Ed25519 kid changed across reload")
	}
	if first.RSAPublicKey().N.Cmp(second.RSAPublicKey().N) != 0 {
		t.Fatalf("RSA modulus changed across reload")
	}
}

// TestEphemeralKeySetWhenNoPath confirms an empty path yields an in-memory key
// set (development behaviour) with exactly the three active keys.
func TestEphemeralKeySetWhenNoPath(t *testing.T) {
	ks, err := LoadOrCreateKeySet("")
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet(\"\"): %v", err)
	}
	if got := len(ks.PublicJWKS().Keys); got != 3 {
		t.Fatalf("ephemeral PublicJWKS returned %d keys, want 3", got)
	}
	if ks.storePath != "" {
		t.Fatalf("ephemeral key set should have no store path")
	}
}

// The lifetimes a signing package would declare. The crypto package signs with
// whatever lifetime its caller passes, so it declares none of its own.
const (
	shorterTestLifetime = time.Hour
	longerTestLifetime  = 48 * time.Hour
)

func init() {
	DeclareSignedLifetime("longer-lived test artefact", longerTestLifetime)
	DeclareSignedLifetime("shorter-lived test artefact", shorterTestLifetime)
}

// rewriteKeyStore loads the key store file under dir as JSON, lets change
// alter it, and writes it back: the state a store is in when it was written
// at another time, or by a build that recorded no retirement times.
func rewriteKeyStore(t *testing.T, dir string, change func(store map[string]interface{}, retired []map[string]interface{})) {
	t.Helper()
	path := filepath.Join(dir, keyStoreFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the key store: %v", err)
	}
	var store map[string]interface{}
	if err := json.Unmarshal(raw, &store); err != nil {
		t.Fatalf("parse the key store: %v", err)
	}
	var retired []map[string]interface{}
	entries, _ := store["retired_public_keys"].([]interface{})
	for _, entry := range entries {
		retired = append(retired, entry.(map[string]interface{}))
	}
	change(store, retired)
	raw, err = json.Marshal(store)
	if err != nil {
		t.Fatalf("encode the key store: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write the key store: %v", err)
	}
}

// storedRetiredKids returns the kid of every retired key the key store file
// under dir holds.
func storedRetiredKids(t *testing.T, dir string) []string {
	t.Helper()
	var kids []string
	rewriteKeyStore(t, dir, func(_ map[string]interface{}, retired []map[string]interface{}) {
		for _, entry := range retired {
			kids = append(kids, entry["kid"].(string))
		}
	})
	return kids
}

func publishes(ks *KeySet, kid string) bool {
	for _, key := range ks.PublicJWKS().Keys {
		if key.Kid == kid {
			return true
		}
	}
	return false
}

// The retention period is the longest lifetime a signing package declared,
// and declaring a shorter one for the same artefact does not shorten it.
func TestRetiredKeyRetentionIsTheLongestDeclaredLifetime(t *testing.T) {
	period, artefact := RetiredKeyRetention()
	if period != longerTestLifetime || artefact != "longer-lived test artefact" {
		t.Fatalf("RetiredKeyRetention() = %s (%s), want %s (longer-lived test artefact)", period, artefact, longerTestLifetime)
	}
	DeclareSignedLifetime("longer-lived test artefact", time.Minute)
	if period, _ := RetiredKeyRetention(); period != longerTestLifetime {
		t.Fatalf("RetiredKeyRetention() = %s after a shorter declaration, want %s", period, longerTestLifetime)
	}
}

// OpenID Connect Core 1.0 Section 10.1.1: "The JWK Set document at the
// jwks_uri SHOULD retain recently decommissioned signing keys for a reasonable
// period of time to facilitate a smooth transition." A retired key is in the
// JWK Set and resolvable by kid for the retention period, also after the key
// store is reloaded, and is in neither the JWK Set nor the key store once the
// period has ended.
func TestRetiredKeyIsPublishedForTheRetentionPeriodAndThenDropped(t *testing.T) {
	dir := t.TempDir()
	retention, _ := RetiredKeyRetention()

	ks, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	retiredKids := []string{ks.RSAKeyID(), ks.ECKeyID(), ks.Ed25519KeyID()}
	before := time.Now()
	if err := ks.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if ks.RSAKeyID() == retiredKids[0] {
		t.Fatalf("RSA kid did not change after rotation")
	}

	inThePeriod := func(when string, set *KeySet) {
		t.Helper()
		for _, kid := range retiredKids {
			if !publishes(set, kid) {
				t.Fatalf("%s: the JWK Set does not hold the retired key %s", when, kid)
			}
			if _, ok := set.GetJWKByID(kid); !ok {
				t.Fatalf("%s: the retired key %s does not resolve by kid", when, kid)
			}
		}
		if got := len(set.PublicJWKS().Keys); got != 6 {
			t.Fatalf("%s: the JWK Set holds %d keys, want the three current and the three retired", when, got)
		}
	}
	inThePeriod("after the rotation", ks)

	described := ks.RetiredKeys()
	if len(described) != 3 {
		t.Fatalf("RetiredKeys() lists %d keys, want 3", len(described))
	}
	for _, key := range described {
		if key.RetiredAt.Before(before) || key.RetiredAt.After(time.Now()) {
			t.Fatalf("retired key %s: retired_at %s is not the time of the rotation", key.Kid, key.RetiredAt)
		}
		if !key.PublishedUntil.Equal(key.RetiredAt.Add(retention)) {
			t.Fatalf("retired key %s: published until %s, want retired_at plus %s", key.Kid, key.PublishedUntil, retention)
		}
	}

	reloaded, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("reload after rotation: %v", err)
	}
	inThePeriod("after a reload", reloaded)
	if got := reloaded.RetiredKeys(); len(got) != 3 || !got[0].RetiredAt.Equal(described[0].RetiredAt) {
		t.Fatalf("the retirement time did not survive the reload: %+v, want %s", got, described[0].RetiredAt)
	}

	// One minute of the period is left.
	rewriteKeyStore(t, dir, func(_ map[string]interface{}, retired []map[string]interface{}) {
		for _, entry := range retired {
			entry["retired_at"] = time.Now().Add(time.Minute - retention).Format(time.RFC3339Nano)
		}
	})
	nearTheEnd, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("reload near the end of the period: %v", err)
	}
	inThePeriod("a minute before the period ends", nearTheEnd)

	// The period ended a second ago.
	rewriteKeyStore(t, dir, func(_ map[string]interface{}, retired []map[string]interface{}) {
		for _, entry := range retired {
			entry["retired_at"] = time.Now().Add(-retention - time.Second).Format(time.RFC3339Nano)
		}
	})
	afterThePeriod, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("reload after the period: %v", err)
	}
	for _, kid := range retiredKids {
		if publishes(afterThePeriod, kid) {
			t.Fatalf("the JWK Set still holds %s after its retention period", kid)
		}
		if _, ok := afterThePeriod.GetJWKByID(kid); ok {
			t.Fatalf("%s still resolves by kid after its retention period", kid)
		}
	}
	if got := len(afterThePeriod.PublicJWKS().Keys); got != 3 {
		t.Fatalf("the JWK Set holds %d keys after the period, want the three current ones", got)
	}
	if kids := storedRetiredKids(t, dir); len(kids) != 0 {
		t.Fatalf("the key store still holds the retired keys %v after their retention period", kids)
	}
	if afterThePeriod.RSAKeyID() != ks.RSAKeyID() {
		t.Fatalf("dropping the retired keys changed the current RSA kid")
	}
}

// A key set that stays loaded drops a retired key when its period ends,
// without a restart or another rotation, and removes it from the key store.
// A key retired later stays.
func TestRetiredKeyLeavesARunningKeySetWhenItsPeriodEnds(t *testing.T) {
	dir := t.TempDir()
	retention, _ := RetiredKeyRetention()

	ks, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	firstGeneration := ks.RSAKeyID()
	if err := ks.Rotate(); err != nil {
		t.Fatalf("first Rotate: %v", err)
	}
	secondGeneration := ks.RSAKeyID()
	if err := ks.Rotate(); err != nil {
		t.Fatalf("second Rotate: %v", err)
	}

	// The first rotation, which retired the first three keys, is now a full
	// period in the past.
	ks.mu.Lock()
	for i := 0; i < 3; i++ {
		ks.retired[i].RetiredAt = time.Now().Add(-retention)
	}
	ks.mu.Unlock()

	if _, ok := ks.GetJWKByID(firstGeneration); ok {
		t.Fatalf("%s still resolves by kid at the end of its retention period", firstGeneration)
	}
	if publishes(ks, firstGeneration) {
		t.Fatalf("the JWK Set still holds %s at the end of its retention period", firstGeneration)
	}
	if !publishes(ks, secondGeneration) {
		t.Fatalf("the JWK Set dropped %s, which was retired a moment ago", secondGeneration)
	}
	if got := len(ks.PublicJWKS().Keys); got != 6 {
		t.Fatalf("the JWK Set holds %d keys, want the three current and the three retired last", got)
	}
	stored := storedRetiredKids(t, dir)
	if len(stored) != 3 {
		t.Fatalf("the key store holds the retired keys %v, want the three retired last", stored)
	}
	for _, kid := range stored {
		if kid == firstGeneration {
			t.Fatalf("the key store still holds %s after its retention period", kid)
		}
	}
}

// A key store written before retirement times were recorded holds retired
// keys with no retired_at. created_at is the time of the last rotation, so it
// is the latest any of them can have been retired: each is published until
// created_at plus the retention period, and dropped after.
func TestRetiredKeyWithNoRecordedTimeCountsFromTheLastRotation(t *testing.T) {
	retention, _ := RetiredKeyRetention()

	for name, test := range map[string]struct {
		lastRotation time.Duration // how long ago
		published    bool
	}{
		"the last rotation was within the period": {lastRotation: retention - time.Minute, published: true},
		"the last rotation was before the period": {lastRotation: retention + time.Second, published: false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			ks, err := LoadOrCreateKeySet(dir)
			if err != nil {
				t.Fatalf("LoadOrCreateKeySet: %v", err)
			}
			retiredKid := ks.RSAKeyID()
			if err := ks.Rotate(); err != nil {
				t.Fatalf("Rotate: %v", err)
			}
			createdAt := time.Now().Add(-test.lastRotation)
			rewriteKeyStore(t, dir, func(store map[string]interface{}, retired []map[string]interface{}) {
				store["created_at"] = createdAt.Format(time.RFC3339Nano)
				for _, entry := range retired {
					delete(entry, "retired_at")
				}
			})

			loaded, err := LoadOrCreateKeySet(dir)
			if err != nil {
				t.Fatalf("load a key store with no retirement times: %v", err)
			}
			if got := publishes(loaded, retiredKid); got != test.published {
				t.Fatalf("the JWK Set holds the retired key: %v, want %v", got, test.published)
			}
			if _, ok := loaded.GetJWKByID(retiredKid); ok != test.published {
				t.Fatalf("the retired key resolves by kid: %v, want %v", ok, test.published)
			}
			if !test.published {
				if kids := storedRetiredKids(t, dir); len(kids) != 0 {
					t.Fatalf("the key store still holds the retired keys %v", kids)
				}
				return
			}
			for _, key := range loaded.RetiredKeys() {
				if !key.RetiredAt.Equal(createdAt) {
					t.Fatalf("retired key %s counts from %s, want the last rotation at %s", key.Kid, key.RetiredAt, createdAt)
				}
			}
		})
	}
}

// TestPersistedKeySetSignsVerifiably ensures a reloaded key set still produces
// tokens that validate, proving the private material round-trips correctly.
func TestPersistedKeySetSignsVerifiably(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	svc := NewJWTService(first, "https://op.example.com")
	token, err := svc.CreateAccessToken(AccessToken{Subject: "alice", Audience: "https://rs.example/", ClientID: "demo-app", Scope: "openid", Lifetime: time.Hour})
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}

	reloaded, err := LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	reloadedSvc := NewJWTService(reloaded, "https://op.example.com")
	if _, err := reloadedSvc.ValidateToken(token); err != nil {
		t.Fatalf("token signed by first key set failed to validate against reloaded key set: %v", err)
	}

	_ = filepath.Join(dir, keyStoreFile)
}
