package oidc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// handleRotateKeys performs an operator-triggered OP signing-key rotation so
// clients can observe a new kid while the keys it replaces stay published.
// OpenID Connect Core 1.0 Section 10.1.1: "The JWK Set document at the
// jwks_uri SHOULD retain recently decommissioned signing keys for a reasonable
// period of time to facilitate a smooth transition." The period is
// crypto.RetiredKeyRetention: the longest lifetime of anything the key set
// signs, after which nothing a retired key signed can still be valid and the
// key is removed. Disabled unless configured.
func (p *Plugin) handleRotateKeys(w http.ResponseWriter, r *http.Request) {
	if p.keyRotationToken == "" {
		writeOIDCError(w, http.StatusNotFound, "not_found", "Key rotation is not enabled")
		return
	}
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok || !subtleConstantTimeEqual(token, p.keyRotationToken) {
		writeBearerError(w, http.StatusUnauthorized, "invalid_token", "Valid operator token required")
		return
	}
	if p.keySet == nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "server_error", "Key set unavailable")
		return
	}

	before := p.keySet.RSAKeyID()
	if err := p.keySet.Rotate(); err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "Key rotation failed")
		return
	}
	after := p.keySet.RSAKeyID()

	// The retired keys as the JWK Set at the jwks_uri holds them: handleJWKS
	// publishes no OKP key.
	retention, longestLived := crypto.RetiredKeyRetention()
	retired := make([]crypto.RetiredKey, 0)
	var previousPublishedUntil time.Time
	for _, key := range p.keySet.RetiredKeys() {
		if key.Kty == "OKP" {
			continue
		}
		retired = append(retired, key)
		if key.Kid == before {
			previousPublishedUntil = key.PublishedUntil
		}
	}

	p.emitEvent(p.getSessionFromRequest(r), lookingglass.EventTypeSecurityWarning, "OP Signing Keys Rotated", map[string]interface{}{
		"previous_rsa_kid":              before,
		"current_rsa_kid":               after,
		"jwks_uri":                      strings.TrimRight(p.mockIdP.GetIssuer(), "/") + "/oidc/.well-known/jwks.json",
		"retired_key_retention_seconds": int64(retention.Seconds()),
		"longest_lived_signed_artefact": longestLived,
		"retired_keys":                  retired,
	}, lookingglass.Annotation{
		Type:  lookingglass.AnnotationTypeExplanation,
		Title: "OP Signing Key Rotation",
		Description: fmt.Sprintf("New signing keys were generated. Each key they replace stays in the JWK Set for %s after the rotation and is then removed. "+
			"That is the longest lifetime of anything this key set signs (the %s), so by then nothing a retired key signed can still be valid. "+
			"retired_keys lists every retired key the JWK Set holds now, with the time it was retired and the time it leaves.", retention, longestLived),
		Reference: "OpenID Connect Core 1.0 Section 10.1.1",
	})

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"rotated":                       true,
		"previous_rsa_kid":              before,
		"current_rsa_kid":               after,
		"previous_keys_published_until": previousPublishedUntil.UTC().Format(time.RFC3339),
	})
}
