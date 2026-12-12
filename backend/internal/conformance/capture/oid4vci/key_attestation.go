package oid4vci

import (
	"context"
	"fmt"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// The rules a Credential Issuer applies to a key attestation in the
// key_attestation JOSE header of a jwt proof (OID4VCI 1.0 Appendix D.1 and
// Appendix F.1). The conformance client signs each attestation with a key of
// its own, so the issuer has no trust anchor for it, and requests a
// configuration that requires no key attestation: the issuer reads the
// attestation and applies these rules without relying on what it attests.

const selfAttested = "The conformance client redeems a pre-authorized code for the " + capture.IssuedConfiguration + " configuration, which requires no key attestation, fetches a c_nonce, " +
	"and sends /oid4vci/credential one jwt proof whose key_attestation header is a key-attestation+jwt it signed with a key of its own, which the issuer has no trust anchor for. "

func init() {
	capture.Register("CI-027", capture.Entry{
		Passing: &capture.Scenario{
			Name: "proof-key-among-attested-keys",
			Description: selfAttested + "The attestation carries iat, exp, the c_nonce in nonce, and the proof key in attested_keys. " +
				"The capture checks that the one Credential returned is bound by cnf.jwk to that key.",
			Actor:    conformance.ActorConformanceClient,
			Expected: conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return attestedRequest(ctx, env, nil, "")
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "proof-key-not-among-attested-keys",
			Description: selfAttested + "The attestation is complete, but its attested_keys holds another key the conformance client generated, not the key that signed the proof.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return attestedRequest(ctx, env, func(claims, other map[string]any) {
					claims["attested_keys"] = []any{other}
				}, "invalid_proof")
			},
		}},
	})

	capture.Register("CI-028", capture.Entry{
		Passing: &capture.Scenario{
			Name: "attestation-nonce-is-the-c-nonce",
			Description: selfAttested + "The attestation's nonce claim is the c_nonce the Nonce Endpoint just returned, the same value the proof carries. " +
				"The capture checks that the one Credential returned is bound by cnf.jwk to the proof key.",
			Actor:    conformance.ActorConformanceClient,
			Expected: conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return attestedRequest(ctx, env, nil, "")
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "attestation-nonce-not-from-the-issuer",
			Description: selfAttested + "The proof carries the c_nonce, but the attestation's nonce claim is a value the conformance client made up, which the issuer never provided.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return attestedRequest(ctx, env, func(claims, _ map[string]any) {
					claims["nonce"] = "a-nonce-the-issuer-never-provided"
				}, "invalid_nonce")
			},
		}},
	})
}

// attestedRequest sends the self-attested Credential Request, with change
// applied to the key attestation's claims. An accepted request must return
// one Credential, bound to the proof key: the issuer has no trust in the
// attestation, so it binds nothing on its word alone.
func attestedRequest(ctx context.Context, env *capture.Env, change func(claims, other map[string]any), rejectedWith string) (conformance.ArtefactOutcome, error) {
	resp, key, err := capture.AttestedCredentialRequest(ctx, env, change)
	if err != nil {
		return "", err
	}
	outcome, err := capture.CredentialRequestOutcome(resp, rejectedWith)
	if err != nil || outcome != conformance.OutcomeAccepted {
		return outcome, err
	}
	body, err := resp.JSON()
	if err != nil {
		return "", err
	}
	issued, err := capture.IssuedCredentials(body)
	if err != nil {
		return "", err
	}
	if len(issued) != 1 {
		return "", fmt.Errorf("the issuer returned %d Credentials for one proof with a key attestation it has no trust in", len(issued))
	}
	issuerSigned, _, _ := strings.Cut(issued[0], "~")
	_, credentialClaims, err := capture.JWTParts(issuerSigned)
	if err != nil {
		return "", fmt.Errorf("issued credential: %w", err)
	}
	cnf, _ := credentialClaims["cnf"].(map[string]any)
	bound, _ := cnf["jwk"].(map[string]any)
	want, err := key.PublicJWK()
	if err != nil {
		return "", err
	}
	for _, member := range []string{"kty", "crv", "x", "y"} {
		if bound[member] != want[member] {
			return "", fmt.Errorf("the Credential's cnf.jwk is not the proof key")
		}
	}
	return conformance.OutcomeAccepted, nil
}
