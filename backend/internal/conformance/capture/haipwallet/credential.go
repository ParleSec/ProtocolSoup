package haipwallet

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// The wallet's pre-authorized HAIP issuance: DPoP at the Token and
// Credential Endpoints (HAIP 1.0 Section 4), the key attestation in its
// proof (HAIP 1.0 Section 4.5.1) and the encrypted Credential Request and
// Response (OpenID4VCI 1.0 Sections 8.2 and 10).

const (
	stepCredential     = "Credential Request"
	stepIssuerMetadata = "Fetch Credential Issuer Metadata"
	stepProofBuilt     = "Build Credential Proof JWT"

	typKeyAttestation = "key-attestation+jwt"
	useDPoPNonce      = "use_dpop_nonce"
)

// preAuthorizedHAIPImport imports a pre-authorized offer for the HAIP
// configuration and checks the wallet stored the Credential.
func preAuthorizedHAIPImport(ctx context.Context, env *capture.Env) (*capture.WalletResult, error) {
	link, err := preAuthorizedOfferLink(ctx, env, haipConfigurationID)
	if err != nil {
		return nil, err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return nil, err
	}
	if err := issued(result); err != nil {
		return nil, err
	}
	return result, nil
}

// encryptedCredentialResponse checks OpenID4VCI 1.0 Section 10 in both
// directions on the recorded Credential Request: an application/jwt JWE out,
// an application/jwt JWE back whose alg and enc the issuer's metadata
// advertised, and a stored Credential, so the wallet decrypted it.
func encryptedCredentialResponse(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	result, err := preAuthorizedHAIPImport(ctx, env)
	if err != nil {
		return "", err
	}
	credential, err := completedHop(result, stepCredential)
	if err != nil {
		return "", err
	}
	if contentType := hopHeader(credential.RequestHeaders, "Content-Type"); !strings.HasPrefix(contentType, "application/jwt") {
		return "", fmt.Errorf("the Credential Request was sent as %q, not application/jwt", contentType)
	}
	if _, err := jweHeader(credential.RequestBody); err != nil {
		return "", fmt.Errorf("the Credential Request body: %w", err)
	}
	if contentType := hopHeader(credential.ResponseHeaders, "Content-Type"); !strings.HasPrefix(contentType, "application/jwt") {
		return "", fmt.Errorf("the Credential Response came back as %q, not application/jwt", contentType)
	}
	header, err := jweHeader(credential.ResponseBody)
	if err != nil {
		return "", fmt.Errorf("the Credential Response body: %w", err)
	}
	metadata, err := issuerMetadataHop(result)
	if err != nil {
		return "", err
	}
	encryption, _ := metadata["credential_response_encryption"].(map[string]any)
	algs, _ := encryption["alg_values_supported"].([]any)
	encs, _ := encryption["enc_values_supported"].([]any)
	alg, _ := header["alg"].(string)
	enc, _ := header["enc"].(string)
	if !containsString(algs, alg) || !containsString(encs, enc) {
		return "", fmt.Errorf("the Credential Response JWE uses alg %q and enc %q; the metadata advertised %v and %v", alg, enc, algs, encs)
	}
	return conformance.OutcomeAccepted, nil
}

// issuerMetadataHop returns the Credential Issuer Metadata the wallet fetched,
// whether it came as JSON or as signed metadata.
func issuerMetadataHop(result *capture.WalletResult) (map[string]any, error) {
	hop, err := completedHop(result, stepIssuerMetadata)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(hopHeader(hop.ResponseHeaders, "Content-Type"), "application/jwt") {
		_, claims, err := capture.JWTParts(hop.ResponseBody)
		if err != nil {
			return nil, fmt.Errorf("signed Credential Issuer Metadata: %w", err)
		}
		return claims, nil
	}
	metadata := hopJSON(hop.ResponseBody)
	if metadata == nil {
		return nil, fmt.Errorf("the Credential Issuer Metadata is not a JSON object: %s", capture.Truncate([]byte(hop.ResponseBody)))
	}
	return metadata, nil
}

// counterpartyUnnegotiatedAlgorithm imports the counterparty's cw-072 offer,
// whose Credential Response is encrypted with ECDH-ES+A256KW instead of the
// negotiated ECDH-ES.
func counterpartyUnnegotiatedAlgorithm(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	link, err := counterpartyOfferLink(env, "cw-072")
	if err != nil {
		return "", err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return "", err
	}
	if result.Hop(stepCredential) == nil {
		return "", fmt.Errorf("the wallet sent no Credential Request: %s", walletError(result))
	}
	return refused(result, "parse encrypted credential response", `"ECDH-ES+A256KW"`)
}

// counterpartyPlaintextResponse imports the counterparty's cw-072-plaintext
// offer, whose Credential Endpoint answers the wallet's encrypted Credential
// Request, which asked for an encrypted response, in plaintext
// application/json. OpenID4VCI 1.0 Section 10: "When encryption of a message
// was required but the received message is unencrypted, it SHOULD be
// rejected."
func counterpartyPlaintextResponse(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	link, err := counterpartyOfferLink(env, "cw-072-plaintext")
	if err != nil {
		return "", err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return "", err
	}
	credential, err := completedHop(result, stepCredential)
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, walletError(result))
	}
	if !strings.HasPrefix(strings.ToLower(hopHeader(credential.RequestHeaders, "Content-Type")), "application/jwt") {
		return "", fmt.Errorf("the wallet sent its Credential Request as %q, not an encrypted application/jwt", hopHeader(credential.RequestHeaders, "Content-Type"))
	}
	if !strings.HasPrefix(strings.ToLower(hopHeader(credential.ResponseHeaders, "Content-Type")), "application/json") {
		return "", fmt.Errorf("the counterparty answered with %q rather than plaintext application/json", hopHeader(credential.ResponseHeaders, "Content-Type"))
	}
	return refused(result, "unencrypted application/json")
}

// issuerSignatureThroughX5C checks the x5c header of the Credential the wallet
// stored against HAIP 1.0 Section 6.1.1: the leaf's key verifies the issuer
// signature, no certificate is self-signed, and the leaf names the
// Credential's iss.
func issuerSignatureThroughX5C(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	result, err := preAuthorizedHAIPImport(ctx, env)
	if err != nil {
		return "", err
	}
	credential, _ := result.Body["credential_jwt"].(string)
	issuerJWT, _, _ := strings.Cut(credential, "~")
	header, claims, err := capture.JWTParts(issuerJWT)
	if err != nil {
		return "", fmt.Errorf("issuer-signed JWT: %w", err)
	}
	if err := verifySignedUnderX5C("the issuer-signed", header, issuerJWT); err != nil {
		return "", err
	}
	leaf, err := x5cLeaf(header)
	if err != nil {
		return "", err
	}
	iss, _ := claims["iss"].(string)
	for _, name := range leaf.URIs {
		if name.String() == iss {
			return conformance.OutcomeAccepted, nil
		}
	}
	return "", fmt.Errorf("the x5c leaf names %v, not the iss %q", leaf.URIs, iss)
}

// x5cLeaf parses the first certificate of an x5c header.
func x5cLeaf(header map[string]any) (*x509.Certificate, error) {
	chain, _ := header["x5c"].([]any)
	if len(chain) == 0 {
		return nil, fmt.Errorf("the issuer-signed JWT has no x5c header")
	}
	encoded, _ := chain[0].(string)
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode the x5c leaf: %w", err)
	}
	return x509.ParseCertificate(der)
}

// counterpartyUntrustedIssuerCA imports the counterparty's cw-h021 offer,
// whose SD-JWT VC is signed under a CA the wallet does not trust.
func counterpartyUntrustedIssuerCA(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	link, err := counterpartyOfferLink(env, "cw-h021")
	if err != nil {
		return "", err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return "", err
	}
	if _, err := completedHop(result, stepCredential); err != nil {
		return "", fmt.Errorf("%w: %s", err, walletError(result))
	}
	return refused(result, "issuer signature")
}

// dpopNonceHandled checks that every Token and Credential Request carried a
// DPoP proof, and that each use_dpop_nonce challenge was answered by a
// repeat whose proof carries the DPoP-Nonce value (RFC 9449 Sections 8 and
// 9, HAIP 1.0 Section 4).
func dpopNonceHandled(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	result, err := preAuthorizedHAIPImport(ctx, env)
	if err != nil {
		return "", err
	}
	tokenChallenges, err := nonceChallengesHandled(hopsOf(result, stepToken), stepToken)
	if err != nil {
		return "", err
	}
	if tokenChallenges == 0 {
		return "", fmt.Errorf("the Token Endpoint issued no use_dpop_nonce challenge, so the exchange cannot show the wallet handling DPoP-Nonce")
	}
	if _, err := nonceChallengesHandled(hopsOf(result, stepCredential), stepCredential); err != nil {
		return "", err
	}
	credential, err := completedHop(result, stepCredential)
	if err != nil {
		return "", err
	}
	if scheme, _, _ := strings.Cut(hopHeader(credential.RequestHeaders, "Authorization"), " "); scheme != "DPoP" {
		return "", fmt.Errorf("the Credential Request presents the Access Token with the %q scheme, not DPoP", scheme)
	}
	return conformance.OutcomeAccepted, nil
}

// nonceChallengesHandled walks the hops of one endpoint in order. Every hop
// must carry a DPoP proof. A 400 or 401 use_dpop_nonce challenge must carry
// a DPoP-Nonce header and be followed by a repeat whose proof nonce equals
// it. It returns how many challenges were handled.
func nonceChallengesHandled(hops []capture.WalletHop, step string) (int, error) {
	if len(hops) == 0 {
		return 0, fmt.Errorf("the wallet recorded no %s hop", step)
	}
	handled := 0
	for i := range hops {
		hop := &hops[i]
		if hopHeader(hop.RequestHeaders, "DPoP") == "" {
			return 0, fmt.Errorf("%s %d of %d carries no DPoP proof", step, i+1, len(hops))
		}
		if !isNonceChallenge(hop) {
			continue
		}
		nonce := hopHeader(hop.ResponseHeaders, "DPoP-Nonce")
		if nonce == "" {
			return 0, fmt.Errorf("%s was challenged with use_dpop_nonce but no DPoP-Nonce header", step)
		}
		if i+1 >= len(hops) {
			return 0, fmt.Errorf("%s was challenged with use_dpop_nonce and the wallet did not repeat it", step)
		}
		_, claims, err := capture.JWTParts(hopHeader(hops[i+1].RequestHeaders, "DPoP"))
		if err != nil {
			return 0, fmt.Errorf("%s repeat DPoP proof: %w", step, err)
		}
		if claims["nonce"] != nonce {
			return 0, fmt.Errorf("%s repeat DPoP proof carries nonce %v, not the DPoP-Nonce value %q", step, claims["nonce"], nonce)
		}
		handled++
	}
	return handled, nil
}

// isNonceChallenge reports whether a hop's response is an RFC 9449 nonce
// challenge: a 400 with error use_dpop_nonce (Section 8), or a 401 whose
// WWW-Authenticate or body names it, or that carries only a DPoP-Nonce
// header (Section 9).
func isNonceChallenge(hop *capture.WalletHop) bool {
	switch hop.ResponseStatus {
	case http.StatusBadRequest:
		return hopJSON(hop.ResponseBody)["error"] == useDPoPNonce
	case http.StatusUnauthorized:
		return strings.Contains(hopHeader(hop.ResponseHeaders, "WWW-Authenticate"), useDPoPNonce) ||
			hopJSON(hop.ResponseBody)["error"] == useDPoPNonce ||
			hopHeader(hop.ResponseHeaders, "DPoP-Nonce") != ""
	}
	return false
}

// counterpartyChallengeWithoutNonce imports the counterparty's cw-h004 offer,
// whose Token Endpoint answers the wallet's DPoP-bound Token Request with
// use_dpop_nonce and no DPoP-Nonce header. The wallet must send exactly one
// Token Request, carrying a DPoP proof, and stop: a repeat could carry no
// nonce the server supplied (RFC 9449 Section 8).
func counterpartyChallengeWithoutNonce(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	link, err := counterpartyOfferLink(env, "cw-h004")
	if err != nil {
		return "", err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return "", err
	}
	tokens := hopsOf(result, stepToken)
	if len(tokens) == 0 {
		return "", fmt.Errorf("the wallet sent no Token Request: %s", walletError(result))
	}
	if len(tokens) > 1 {
		return "", fmt.Errorf("the wallet sent %d Token Requests after a use_dpop_nonce challenge that supplied no DPoP-Nonce to retry with", len(tokens))
	}
	token := &tokens[0]
	if hopHeader(token.RequestHeaders, "DPoP") == "" {
		return "", fmt.Errorf("the Token Request carries no DPoP proof, so the counterparty issued no nonce challenge: %s", walletError(result))
	}
	if !isNonceChallenge(token) || hopHeader(token.ResponseHeaders, "DPoP-Nonce") != "" {
		return "", fmt.Errorf("the counterparty answered the Token Request with %d rather than use_dpop_nonce without a DPoP-Nonce header", token.ResponseStatus)
	}
	return refused(result, "use_dpop_nonce without DPoP-Nonce header")
}

// walletKeyAttestation is the key attestation the wallet sent in the proofs of
// an encrypted Credential Request, read from the wallet's own Build
// Credential Proof JWT record, with the header of every proof of the request
// and the wallet's answer to the import.
type walletKeyAttestation struct {
	Compact      string
	Header       map[string]any
	Claims       map[string]any
	ProofHeaders []map[string]any
	Import       *capture.WalletResult
}

// importedKeyAttestation runs a HAIP pre-authorized import and returns the
// key attestation its first proof carried, checked to be a
// key-attestation+jwt whose attested_keys include that proof's key.
func importedKeyAttestation(ctx context.Context, env *capture.Env) (*walletKeyAttestation, error) {
	result, err := preAuthorizedHAIPImport(ctx, env)
	if err != nil {
		return nil, err
	}
	event := lookingGlassEvent(result, stepProofBuilt)
	if event == nil {
		return nil, fmt.Errorf("the wallet recorded no %q event, so the proofs it sent cannot be read", stepProofBuilt)
	}
	proofs, _ := event["proofs"].([]any)
	if len(proofs) == 0 {
		return nil, fmt.Errorf("the wallet's %q event records no proofs", stepProofBuilt)
	}
	proofHeaders := make([]map[string]any, 0, len(proofs))
	for index, raw := range proofs {
		proof, _ := raw.(map[string]any)
		compact, _ := proof["raw"].(string)
		proofHeader, _, err := capture.JWTParts(compact)
		if err != nil {
			return nil, fmt.Errorf("proof JWT %d: %w", index, err)
		}
		proofHeaders = append(proofHeaders, proofHeader)
	}
	keyAttestation, _ := proofHeaders[0]["key_attestation"].(string)
	if keyAttestation == "" {
		return nil, fmt.Errorf("the proof carries no key_attestation header")
	}
	header, claims, err := capture.JWTParts(keyAttestation)
	if err != nil {
		return nil, fmt.Errorf("key attestation: %w", err)
	}
	if header["typ"] != typKeyAttestation {
		return nil, fmt.Errorf("key attestation typ is %v, want %s", header["typ"], typKeyAttestation)
	}
	attestedKeys, _ := claims["attested_keys"].([]any)
	if len(attestedKeys) == 0 {
		return nil, fmt.Errorf("key attestation has no attested_keys")
	}
	proofKey, _ := proofHeaders[0]["jwk"].(map[string]any)
	if !attestsKey(attestedKeys, proofKey) {
		return nil, fmt.Errorf("key attestation attested_keys do not include the proof jwk")
	}
	return &walletKeyAttestation{Compact: keyAttestation, Header: header, Claims: claims, ProofHeaders: proofHeaders, Import: result}, nil
}

// keyAttestationExpires checks OpenID4VCI 1.0 Appendix D.1 on the wallet's
// key attestation: used with the jwt proof type, it carries exp, the time the
// attestation and its keys expire, and that time is later than iat and has
// not passed.
func keyAttestationExpires(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	attestation, err := importedKeyAttestation(ctx, env)
	if err != nil {
		return "", err
	}
	exp, hasExp := attestation.Claims["exp"].(float64)
	iat, hasIat := attestation.Claims["iat"].(float64)
	if !hasExp || !hasIat {
		return "", fmt.Errorf("key attestation carries iat %v and exp %v, want a NumericDate in each", attestation.Claims["iat"], attestation.Claims["exp"])
	}
	if exp <= iat || time.Unix(int64(exp), 0).Before(time.Now()) {
		return "", fmt.Errorf("key attestation exp %d is not after its iat %d and the present", int64(exp), int64(iat))
	}
	return conformance.OutcomeAccepted, nil
}

// keyAttestationWithoutExp sends the issuer a jwt proof whose key attestation
// is complete apart from exp. ProtocolSoup answers invalid_proof (OpenID4VCI
// 1.0 Section 8.3.1.2: "one of the provided key proofs is invalid").
func keyAttestationWithoutExp(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	resp, _, err := capture.AttestedCredentialRequest(ctx, env, func(claims, _ map[string]any) {
		delete(claims, "exp")
	})
	if err != nil {
		return "", err
	}
	return capture.CredentialRequestOutcome(resp, "invalid_proof")
}

// AttestedBatch is what a batch Credential Request of the hosted wallet's
// HAIP issuance carried and brought back.
type AttestedBatch struct {
	// Proofs is how many jwt proofs the request carried, each by its own key.
	Proofs int
	// AttestedKeys is how many keys the one key attestation of the request
	// names.
	AttestedKeys int
	// Stored is how many Credentials the wallet holds after the import, each
	// bound to a different attested key.
	Stored int
	// Advertised reports whether the Credential Issuer Metadata the wallet
	// fetched carries batch_credential_issuance.
	Advertised bool
	// Requests is how many Credential Requests the issuer answered 2xx.
	Requests int
}

// ImportAttestedBatch runs a HAIP pre-authorized import in a new wallet
// session and checks HAIP 1.0 Section 4.5.1 on its batch: every proof is by
// its own key and carries the same key attestation, whose attested_keys
// include every proof key, and every Credential the wallet stored is bound to
// a different one of those keys.
func ImportAttestedBatch(ctx context.Context, env *capture.Env) (*AttestedBatch, error) {
	attestation, err := importedKeyAttestation(ctx, env)
	if err != nil {
		return nil, err
	}
	attestedKeys, _ := attestation.Claims["attested_keys"].([]any)
	if len(attestation.ProofHeaders) < 2 {
		return nil, fmt.Errorf("the wallet's Credential Request carries %d proof, so it asked for no batch", len(attestation.ProofHeaders))
	}
	proofKeys := map[string]bool{}
	for index, proofHeader := range attestation.ProofHeaders {
		if proofHeader["key_attestation"] != attestation.Compact {
			return nil, fmt.Errorf("proof %d carries a different key attestation from proof 0", index)
		}
		proofKey, _ := proofHeader["jwk"].(map[string]any)
		if !attestsKey(attestedKeys, proofKey) {
			return nil, fmt.Errorf("the key attestation's attested_keys do not include the key of proof %d", index)
		}
		proofKeys[fmt.Sprint(proofKey["x"], ".", proofKey["y"])] = true
	}
	if len(proofKeys) != len(attestation.ProofHeaders) {
		return nil, fmt.Errorf("the wallet's %d proofs are by %d keys, want one key per proof", len(attestation.ProofHeaders), len(proofKeys))
	}
	stored, _ := attestation.Import.Body["credentials"].([]any)
	boundKeys := map[string]bool{}
	for _, raw := range stored {
		entry, _ := raw.(map[string]any)
		thumbprint, _ := entry["holder_key_thumbprint"].(string)
		if thumbprint == "" {
			return nil, fmt.Errorf("a stored Credential names no holder key: %v", entry["credential_id"])
		}
		boundKeys[thumbprint] = true
	}
	if len(boundKeys) != len(stored) {
		return nil, fmt.Errorf("the wallet's %d stored Credentials are bound to %d keys", len(stored), len(boundKeys))
	}
	metadata, err := issuerMetadataHop(attestation.Import)
	if err != nil {
		return nil, err
	}
	_, advertised := metadata["batch_credential_issuance"].(map[string]any)
	requests := 0
	for _, hop := range hopsOf(attestation.Import, stepCredential) {
		if hop.ResponseStatus >= 200 && hop.ResponseStatus < 300 {
			requests++
		}
	}
	return &AttestedBatch{
		Proofs:       len(attestation.ProofHeaders),
		AttestedKeys: len(attestedKeys),
		Stored:       len(stored),
		Advertised:   advertised,
		Requests:     requests,
	}, nil
}

// batchKeysInOneAttestation checks HAIP 1.0 Section 4.5.1 on the wallet's
// batch: all the public keys of the Credential Request are attested within a
// single key attestation.
func batchKeysInOneAttestation(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	batch, err := ImportAttestedBatch(ctx, env)
	if err != nil {
		return "", err
	}
	if batch.AttestedKeys != batch.Proofs {
		return "", fmt.Errorf("the key attestation names %d keys for a request of %d proofs", batch.AttestedKeys, batch.Proofs)
	}
	return conformance.OutcomeAccepted, nil
}

// batchInOneRequest checks HAIP 1.0 Section 4 on the wallet's issuance: the
// issuer's metadata carries batch_credential_issuance, and the wallet gets
// its Credentials of one Credential Dataset from one Credential Request.
func batchInOneRequest(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	batch, err := ImportAttestedBatch(ctx, env)
	if err != nil {
		return "", err
	}
	if !batch.Advertised {
		return "", fmt.Errorf("the Credential Issuer Metadata the wallet fetched carries no batch_credential_issuance")
	}
	if batch.Requests != 1 || batch.Stored < 2 {
		return "", fmt.Errorf("the wallet stored %d Credentials from %d Credential Requests, want several from one", batch.Stored, batch.Requests)
	}
	return conformance.OutcomeAccepted, nil
}

// keyAttestationChain checks HAIP 1.0 Section 4.5.1 on the wallet's key
// attestation: the wallet supports key attestations, and the attestation's
// x5c holds the key that verifies its signature, excludes the trust anchor
// and is not self-signed.
func keyAttestationChain(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	attestation, err := importedKeyAttestation(ctx, env)
	if err != nil {
		return "", err
	}
	if err := verifySignedUnderX5C("the key attestation", attestation.Header, attestation.Compact); err != nil {
		return "", err
	}
	return conformance.OutcomeAccepted, nil
}

// keyAttestationWithoutLevels checks OpenID4VCI 1.0 Appendix D.2 on the
// wallet's key attestation: each key_storage and user_authentication value is
// an assertion of ISO/IEC 18045 attack-potential resistance, and the hosted
// wallet's software keys can back none, so the attestation carries neither.
func keyAttestationWithoutLevels(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	attestation, err := importedKeyAttestation(ctx, env)
	if err != nil {
		return "", err
	}
	for _, claim := range []string{"key_storage", "user_authentication"} {
		if _, present := attestation.Claims[claim]; present {
			return "", fmt.Errorf("key attestation claims %s %v, which the hosted wallet's software keys cannot back", claim, attestation.Claims[claim])
		}
	}
	return conformance.OutcomeAccepted, nil
}

// attestsKey reports whether one attested EC key has the proof key's
// curve point.
func attestsKey(attestedKeys []any, key map[string]any) bool {
	if key == nil {
		return false
	}
	for _, raw := range attestedKeys {
		attested, _ := raw.(map[string]any)
		if attested["kty"] == key["kty"] && attested["crv"] == key["crv"] && attested["x"] == key["x"] && attested["y"] == key["y"] {
			return true
		}
	}
	return false
}

// counterpartyDemandsLevels imports the counterparty's cw-101 offer, whose
// configuration demands iso_18045_high key_storage and user_authentication.
func counterpartyDemandsLevels(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	link, err := counterpartyOfferLink(env, "cw-101")
	if err != nil {
		return "", err
	}
	result, err := importCredential(ctx, env, map[string]any{"offer": link})
	if err != nil {
		return "", err
	}
	if result.Hop(stepToken) != nil {
		return "", fmt.Errorf("the wallet sent a Token Request for a configuration demanding levels it cannot back")
	}
	return refused(result, "iso_18045_high", "can back no Appendix D.2 level")
}
