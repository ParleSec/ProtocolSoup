// Package keystoretest dates the retired keys of a key store, for tests of
// what a key set publishes and verifies around the end of a retention period.
package keystoretest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// ReloadWithKeysRetired rewrites the key store under dir so that every retired
// key in it was retired ago ago, and loads it: the key set a restart finds
// that long after the rotation.
func ReloadWithKeysRetired(t testing.TB, dir string, ago time.Duration) *crypto.KeySet {
	t.Helper()
	path := filepath.Join(dir, "keyset.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the key store: %v", err)
	}
	var store map[string]interface{}
	if err := json.Unmarshal(raw, &store); err != nil {
		t.Fatalf("parse the key store: %v", err)
	}
	retired, _ := store["retired_public_keys"].([]interface{})
	if len(retired) == 0 {
		t.Fatal("the key store holds no retired key")
	}
	for _, entry := range retired {
		entry.(map[string]interface{})["retired_at"] = time.Now().Add(-ago).Format(time.RFC3339Nano)
	}
	if raw, err = json.Marshal(store); err != nil {
		t.Fatalf("encode the key store: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write the key store: %v", err)
	}
	ks, err := crypto.LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("load the key store: %v", err)
	}
	return ks
}
