package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
)

// The controller role: controlled identifier documents (Controlled
// Identifiers v1.0) that the verifier dereferences when a Data Integrity
// proof names a verification method at one of these URLs. Each document
// publishes the public key the URL carries, so the party that sends the proof
// holds the matching private key and the proof itself is genuine; each
// scenario then breaks exactly one rule of the document.

// pastDateTimeStamp is the time the revoked and expired verification methods
// state. It is fixed, so the same URL always serves the same document.
const pastDateTimeStamp = "2025-01-01T00:00:00Z"

// identifierScenarios maps a scenario to the one change it makes to an
// otherwise conforming document and verification method.
var identifierScenarios = map[string]func(document, method map[string]interface{}, documentURL string){
	// CID-003: the document's id is not the URL it is retrieved from.
	"cid-003": func(document, _ map[string]interface{}, documentURL string) {
		document["id"] = documentURL + "/another-document"
	},
	// CID-004: the verification method has no type, which Section 2.2 makes
	// REQUIRED, so it is not a conforming verification method.
	"cid-004": func(_, method map[string]interface{}, _ string) {
		delete(method, "type")
	},
	// CID-006: the verification method's controller is another URL.
	"cid-006": func(_, method map[string]interface{}, documentURL string) {
		method["controller"] = documentURL + "/another-controller"
	},
	// CID-008: the verification method was revoked in the past.
	"cid-008": func(_, method map[string]interface{}, _ string) {
		method["revoked"] = pastDateTimeStamp
	},
	// CID-009: the verification method expired in the past.
	"cid-009": func(_, method map[string]interface{}, _ string) {
		method["expires"] = pastDateTimeStamp
	},
}

func (c *counterparty) registerIdentifierRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /scenarios/{scenario}/keys/{key}", c.handleControlledIdentifierDocument)
}

// handleControlledIdentifierDocument serves the controlled identifier
// document of a scenario for the P-256 public key in the path, which is the
// base64url encoding of its JWK.
func (c *counterparty) handleControlledIdentifierDocument(w http.ResponseWriter, r *http.Request) {
	scenario := r.PathValue("scenario")
	change, known := identifierScenarios[scenario]
	if !known {
		http.NotFound(w, r)
		return
	}
	key := r.PathValue("key")
	publicJWK, ok := p256PublicJWK(key)
	if !ok {
		http.Error(w, "the last path segment is the base64url encoding of a P-256 public JWK with the members kty, crv, x and y", http.StatusBadRequest)
		return
	}
	documentURL := c.baseURL + "/scenarios/" + scenario + "/keys/" + key
	methodID := documentURL + "#key-1"
	method := map[string]interface{}{
		"id":           methodID,
		"type":         "JsonWebKey",
		"controller":   documentURL,
		"publicKeyJwk": publicJWK,
	}
	document := map[string]interface{}{
		"@context":           "https://www.w3.org/ns/cid/v1",
		"id":                 documentURL,
		"verificationMethod": []interface{}{method},
		"authentication":     []interface{}{methodID},
	}
	change(document, method, documentURL)
	body, err := json.Marshal(document)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Controlled Identifiers v1.0 Appendix A.1 registers application/cid for
	// documents in this format.
	w.Header().Set("Content-Type", "application/cid")
	_, _ = w.Write(body)
}

// p256PublicJWK decodes the base64url encoding of a JWK and returns it with
// only its public P-256 members. Anything else is refused, so the document
// never repeats arbitrary input.
func p256PublicJWK(encoded string) (map[string]interface{}, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, false
	}
	var jwk map[string]string
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, false
	}
	if len(jwk) != 4 || jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		return nil, false
	}
	for _, coordinate := range []string{jwk["x"], jwk["y"]} {
		decoded, err := base64.RawURLEncoding.DecodeString(coordinate)
		if err != nil || len(decoded) != 32 {
			return nil, false
		}
	}
	return map[string]interface{}{"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}, true
}
