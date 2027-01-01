package oid4vp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// untrustedIssuerHost names the conformance client's own issuer. The .invalid
// top-level domain is reserved (RFC 2606), so it can never be a real issuer.
const untrustedIssuerHost = "issuer.conformance-client.invalid"

func init() {
	capture.Register("HAIP-VP-001", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "leaf-only-x5c",
			Description: "The conformance client fetches the request object of a HAIP request, which the verifier signs under the x509_hash Client Identifier Prefix. Its x5c header must start with a leaf certificate that is not self-signed and whose SHA-256 hash is the client_id, and must not include the self-signed root, which the wallet holds as its own trust anchor. The request object's signature must verify with the leaf key.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         leafOnlyX5C,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The verifier builds the x5c header from its own certificate chain, and OpenID4VP defines no wallet or client request that could make it include the root, so there is nothing for the verifier to reject.",
		},
	})

	capture.Register("HAIP-VP-002", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "issuer-credential-through-x5c",
			Description: "The conformance client obtains an SD-JWT VC from the issuer and reads the x5c header of its issuer-signed JWT: the signing certificate comes first, each certificate is signed by the next, and none is self-signed, so the trust anchor is left out. It presents the credential, with a Key Binding JWT, in an encrypted response to a HAIP request. The verifier resolves the issuer key through that chain to a trust anchor it holds.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         issuerCredentialThroughX5C,
		},
		Failing: []*capture.Scenario{{
			Name:        "self-made-issuer-ca",
			Description: "The conformance client creates its own CA and issuer certificate, signs an SD-JWT VC with the issuer key, and puts only the issuer certificate in the x5c header, leaving its root out as HAIP requires. It presents the credential, with a valid Key Binding JWT, in an encrypted direct_post.jwt response to a HAIP request at /oid4vp/response. Its chain leads to no trust anchor this verifier holds, so the verifier must deny it in the result, which the client reads at /oid4vp/result with the Response Code from the redirect_uri.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         selfMadeIssuerCA,
		}},
	})
}

// leafOnlyX5C checks a HAIP request object's x5c header against HAIP 1.0
// Section 5.
func leafOnlyX5C(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{HAIP: true, ResponseMode: "direct_post.jwt", Credential: capture.SDJWTQuery(capture.UniversityDegreeVCT)})
	if err != nil {
		return "", err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", err
	}
	chain, err := anchorlessChain(object.Header["x5c"])
	if err != nil {
		return "", fmt.Errorf("request object: %w", err)
	}
	leaf := chain[0]
	digest := sha256.Sum256(leaf.Raw)
	if want := "x509_hash:" + base64.RawURLEncoding.EncodeToString(digest[:]); object.Claim("client_id") != want {
		return "", fmt.Errorf("client_id is %q, want the leaf hash %q", object.Claim("client_id"), want)
	}
	if _, err := jwt.Parse(object.Compact, func(*jwt.Token) (any, error) { return leaf.PublicKey, nil }); err != nil {
		return "", fmt.Errorf("request object signature does not verify with the x5c leaf key: %w", err)
	}
	return conformance.OutcomeAccepted, nil
}

// anchorlessChain parses an x5c header value and checks that each
// certificate is signed by the next and that none is self-signed, so the
// chain leaves its trust anchor out.
func anchorlessChain(x5c any) ([]*x509.Certificate, error) {
	rawChain, _ := x5c.([]any)
	if len(rawChain) == 0 {
		return nil, fmt.Errorf("header has no x5c")
	}
	chain := make([]*x509.Certificate, 0, len(rawChain))
	for index, raw := range rawChain {
		encoded, _ := raw.(string)
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d] is not base64 DER: %w", index, err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d] is not a certificate: %w", index, err)
		}
		chain = append(chain, certificate)
	}
	for index, certificate := range chain {
		if certificate.CheckSignatureFrom(certificate) == nil {
			return nil, fmt.Errorf("x5c[%d] (%s) is self-signed; the trust anchor must not be included", index, certificate.Subject.CommonName)
		}
		if index+1 < len(chain) {
			if err := certificate.CheckSignatureFrom(chain[index+1]); err != nil {
				return nil, fmt.Errorf("x5c[%d] is not signed by x5c[%d]: %w", index, index+1, err)
			}
		}
	}
	return chain, nil
}

// selfMadeIssuerCA presents an SD-JWT VC whose x5c chain leads only to a CA
// the conformance client made (HAIP 1.0 Section 6.1.1).
func selfMadeIssuerCA(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	h, err := untrustedIssuerHolder()
	if err != nil {
		return "", err
	}
	decision, err := haipDecision(ctx, env, h)
	if err != nil {
		return "", err
	}
	if decision.Allowed {
		return conformance.OutcomeAccepted, nil
	}
	// credential_signature_invalid: the chain reaches no trust anchor of this
	// verifier, or the verifier holds none.
	for _, code := range decision.ReasonCodes {
		if code != "credential_signature_invalid" {
			return "", fmt.Errorf("verifier denied the presentation for a reason other than issuer trust: %s (%s)",
				strings.Join(decision.ReasonCodes, ", "), strings.Join(decision.Reasons, "; "))
		}
	}
	if len(decision.ReasonCodes) == 0 {
		return "", fmt.Errorf("verifier denied the presentation without a reason code")
	}
	return conformance.OutcomeRejected, nil
}

// issuerCredentialThroughX5C presents an SD-JWT VC the issuer signed, after
// checking its x5c header against HAIP 1.0 Section 6.1.1.
func issuerCredentialThroughX5C(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	h, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	issuerJWT, _, _ := strings.Cut(h.Credential, "~")
	header, _, err := capture.JWTParts(issuerJWT)
	if err != nil {
		return "", err
	}
	if _, err := anchorlessChain(header["x5c"]); err != nil {
		return "", fmt.Errorf("issuer-signed JWT: %w", err)
	}
	decision, err := haipDecision(ctx, env, h)
	if err != nil {
		return "", err
	}
	if !decision.Allowed {
		return "", fmt.Errorf("verifier denied the issuer's credential: %s (%s)",
			strings.Join(decision.ReasonCodes, ", "), strings.Join(decision.Reasons, "; "))
	}
	return conformance.OutcomeAccepted, nil
}

// haipPresentation is one HAIP request the conformance client created and
// answered: the request as a wallet received it, and what the Response
// Endpoint answered the Authorization Response with.
type haipPresentation struct {
	RequestID string
	Object    *capture.RequestObject
	Answer    *capture.Response
}

// presentToHAIPRequest has the verifier create a HAIP request and presents
// h's credential to it in an encrypted response.
func presentToHAIPRequest(ctx context.Context, env *capture.Env, h *capture.SDJWTHolder) (*haipPresentation, error) {
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{HAIP: true, ResponseMode: "direct_post.jwt", Credential: capture.SDJWTQuery(h.VCT)})
	if err != nil {
		return nil, err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return nil, err
	}
	vpToken, err := h.Present(object.Claim("client_id"), object.Claim("nonce"))
	if err != nil {
		return nil, err
	}
	response, err := capture.EncryptResponse(object, map[string]any{"vp_token": json.RawMessage(vpToken), "state": object.Claim("state")})
	if err != nil {
		return nil, err
	}
	resp, err := capture.PostResponse(ctx, env, object, url.Values{"response": {response}})
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("response_uri answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	return &haipPresentation{RequestID: requestID, Object: object, Answer: resp}, nil
}

// haipDecision presents h's credential in an encrypted response to a HAIP
// request and returns the verifier's decision.
func haipDecision(ctx context.Context, env *capture.Env, h *capture.SDJWTHolder) (*capture.Policy, error) {
	presentation, err := presentToHAIPRequest(ctx, env, h)
	if err != nil {
		return nil, err
	}
	// HAIP 1.0 Section 5.1: the Response Endpoint returns a redirect_uri, and
	// the result is read with the Response Code that redirect carries.
	responseCode, err := capture.ResponseCode(presentation.Answer)
	if err != nil {
		return nil, err
	}
	return capture.FetchResultAfterRedirect(ctx, env, presentation.RequestID, responseCode)
}

// untrustedIssuerHolder mints an SD-JWT VC under a CA the conformance client
// generates on the spot, bound to a fresh holder key.
func untrustedIssuerHolder() (*capture.SDJWTHolder, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "ProtocolSoup conformance client CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "ProtocolSoup conformance client issuer"},
		DNSNames:              []string{untrustedIssuerHost},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, caCert, &issuerKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}

	holderKey, err := capture.NewHolderKey()
	if err != nil {
		return nil, err
	}
	holderJWK, err := holderKey.PublicJWK()
	if err != nil {
		return nil, err
	}
	disclosure, digest, err := newDisclosure("given_name", "Conformance")
	if err != nil {
		return nil, err
	}
	issuerJWT := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":     "https://" + untrustedIssuerHost,
		"vct":     capture.UniversityDegreeVCT,
		"iat":     now.Unix(),
		"exp":     now.Add(time.Hour).Unix(),
		"cnf":     map[string]any{"jwk": holderJWK},
		"_sd_alg": "sha-256",
		"_sd":     []string{digest},
	})
	issuerJWT.Header["typ"] = "dc+sd-jwt"
	// HAIP 1.0 Section 6.1.1: the issuer certificate, without the trust anchor.
	issuerJWT.Header["x5c"] = []string{base64.StdEncoding.EncodeToString(issuerDER)}
	signed, err := issuerJWT.SignedString(issuerKey)
	if err != nil {
		return nil, err
	}
	return &capture.SDJWTHolder{Key: holderKey, Credential: signed + "~" + disclosure + "~", VCT: capture.UniversityDegreeVCT}, nil
}

// newDisclosure builds an object-property disclosure and its digest (SD-JWT
// Sections 4.2.1 and 4.2.3).
func newDisclosure(name string, value any) (disclosure, digest string, err error) {
	raw, err := json.Marshal([]any{newSalt(), name, value})
	if err != nil {
		return "", "", err
	}
	disclosure = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(disclosure))
	return disclosure, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// newSalt is a disclosure salt (SD-JWT Section 4.2.1).
func newSalt() string {
	return base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString()))
}

func serialNumber() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return serial
}
