// Package cid registers the Data Integrity requirements: JSON-LD contexts and
// lossless processing (VC Data Integrity 1.0 Sections 2.4, 2.4.1 and 2.4.3)
// and verification methods (VC Data Integrity 1.0 Section 2.1, Controlled
// Identifiers v1.0 Sections 2.2 and 3.3). The verifier meets each of them
// when it checks the Data Integrity proof of an ldp_vc presentation, so every
// exchange here is the conformance client answering one of its requests.
package cid

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// presented is the start of every scenario description: what the conformance
// client holds and what it answers.
const presented = "The conformance client obtains an ldp_vc credential bound to the did:jwk of its own key and fetches a direct_post request object for that credential. "

// accepted is the conformant presentation every passing scenario sends.
const accepted = presented + "It POSTs a verifiable presentation whose Data Integrity proof is made by that key, with the request's nonce as challenge and the Client Identifier as domain. "

// unapprovedContext is a context URL the verifier holds no copy of.
const unapprovedContext = "https://example.org/contexts/wallet-notes/v1"

// build makes the presentation a scenario sends for the request's audience
// and nonce.
type build func(env *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error)

// refusal is the presentation of a failing scenario and the text the
// verifier's reason for refusing it must contain.
type refusal struct {
	build  build
	detail string
	// counterparty is the counterparty scenario whose controlled identifier
	// document the presentation names, when it names one.
	counterparty string
}

// refusals holds the refusal of every failing scenario by its name, so the
// package's test can check each presentation against the verification code
// without a server.
var refusals = map[string]refusal{}

func init() {
	register("DI-001",
		"proof-names-a-did-url", accepted+"The proof's verificationMethod is the DID URL of the key, the did:jwk followed by #0.",
		failing("verification-method-is-not-a-url",
			presented+"It builds the same presentation and then replaces the verificationMethod of its proof with key-1, a string that is not a URL.",
			notAURL, "INVALID_VERIFICATION_METHOD_URL:"), "")
	register("DI-002",
		"data-integrity-context-from-the-local-copy", accepted+"The presentation and its credential name the context https://w3id.org/security/data-integrity/v2, which the verifier resolves to the copy it holds.",
		nil, "The verifier resolves each approved context URL to a file compiled into it, and no request can change the document a URL resolves to there, so there is no presentation it must refuse under this requirement.")
	register("DI-003",
		"every-context-held-locally", accepted+"Every @context value of the presentation and its credential is a context the verifier holds a copy of, so it checks the proof without requesting one.",
		failing("context-without-a-local-copy",
			presented+"It builds the same presentation and then adds "+unapprovedContext+" to its @context, a context URL the verifier holds no copy of.",
			altered(func(presentation map[string]any) {
				contexts, _ := presentation["@context"].([]any)
				presentation["@context"] = append(contexts, unapprovedContext)
			}), `"`+unapprovedContext+`" is not an approved JSON-LD context`), "")
	register("DI-004",
		"approved-contexts-only", accepted+"Every @context value of the presentation and its credential is one of the context URLs the verifier has approved.",
		failing("inline-context",
			presented+"It builds the same presentation and then adds an inline context object to its @context, which defines the term walletNote. An inline context has no known good value to compare with.",
			altered(func(presentation map[string]any) {
				contexts, _ := presentation["@context"].([]any)
				presentation["@context"] = append(contexts, map[string]any{"walletNote": "https://example.org/vocab#walletNote"})
			}), "an inline JSON-LD context is not an approved context"), "")
	register("DI-005",
		"every-member-defined", accepted+"Every member of the presentation and its credential is a term its contexts define, so the proof covers all of it.",
		failing("undefined-term",
			presented+"It builds the same presentation and then adds the member walletNote, a term none of its contexts defines. JSON-LD processing would drop the member, and the proof would not cover it.",
			altered(func(presentation map[string]any) {
				presentation["walletNote"] = "added after the proof was made"
			}), "DATA_LOSS_DETECTION_ERROR: a term of the document is not defined by its contexts"), "")
	register("DI-006",
		"absolute-identifiers", accepted+"Every identifier and type in the presentation and its credential expands to an absolute URL, so none depends on a base URL.",
		failing("relative-identifier",
			presented+"It builds the same presentation and then gives it the id presentations/1, a relative URL. With no base URL there is nothing to resolve it against.",
			altered(func(presentation map[string]any) {
				presentation["id"] = "presentations/1"
			}), `DATA_LOSS_DETECTION_ERROR: @id value "presentations/1" is not an absolute IRI`), "")

	register("CID-001",
		"verification-method-is-a-url", accepted+"The proof's verificationMethod is a DID URL.",
		failing("verification-method-is-not-a-url",
			presented+"It builds the same presentation and then replaces the verificationMethod of its proof with key-1, which is not a valid URL.",
			notAURL, "INVALID_VERIFICATION_METHOD_URL:"), "")
	register("CID-002",
		"identifier-with-a-conforming-document", accepted+"The DID of the proof's verificationMethod expands to a controlled identifier document with an id and a verification method.",
		failing("identifier-without-a-document",
			presented+"It POSTs a verifiable presentation whose holder and verificationMethod are a did:jwk whose method-specific identifier does not decode to a JWK, so the identifier dereferences to no controlled identifier document.",
			func(_ *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
				did := "did:jwk:" + base64.RawURLEncoding.EncodeToString([]byte("not a JSON Web Key"))
				return presentAs(holder, did, did+"#0", nil, audience, nonce)
			}, "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT:"), "")
	register("CID-003",
		"document-id-is-its-url", accepted+"The id of the controlled identifier document is the DID it was dereferenced from.",
		counterpartyDocument("cid-003", "document-id-is-another-url",
			"whose id is another URL than the one it is served at", "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID:"), "")
	register("CID-004",
		"conforming-verification-method", accepted+"The fragment of the proof's verificationMethod names a verification method in the document, with an id, a type, a controller and a public key.",
		counterpartyDocument("cid-004", "verification-method-without-a-type",
			"whose verification method has no type, a property Section 2.2 requires", "has no type"), "")
	register("CID-005",
		"method-id-is-the-identifier", accepted+"The id of the verification method the document holds is the proof's verificationMethod.",
		failing("identifier-names-no-method",
			presented+"It POSTs a verifiable presentation whose proof names the fragment #key-1 of its did:jwk. The only verification method in that DID's document has the id ending in #0, so no method's id equals the identifier.",
			func(_ *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
				return presentAs(holder, holder.DID, holder.DID+"#key-1", nil, audience, nonce)
			}, "is not in the document at"), "")
	register("CID-006",
		"method-controller-is-the-document", accepted+"The controller of the verification method is the DID of the document that holds it.",
		counterpartyDocument("cid-006", "method-controller-is-another-url",
			"whose verification method names another URL as its controller", "INVALID_VERIFICATION_METHOD: controller"), "")
	register("CID-007",
		"method-listed-for-authentication", accepted+"The document lists the verification method under authentication, the relationship a presentation proof is checked against.",
		failing("key-agreement-key",
			presented+"It POSTs a verifiable presentation whose proof is made by a key whose JWK says use enc. The did:jwk of such a key lists its verification method under keyAgreement only, not under authentication.",
			func(_ *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
				publicJWK, err := holder.Key.PublicJWK()
				if err != nil {
					return nil, err
				}
				publicJWK["use"] = "enc"
				did, err := capture.DIDJWK(publicJWK)
				if err != nil {
					return nil, err
				}
				return presentAs(holder, did, did+"#0", publicJWK, audience, nonce)
			}, "INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD:"), "")

	const noHTTPSBinding = "A verification method states this property only in a controlled identifier document published at an https or did:web URL, and the issuer binds Credentials to did:jwk and did:key identifiers alone, so no presentation the verifier allows is proved by a method that carries it."
	registerFailingOnly("CID-008", noHTTPSBinding,
		counterpartyDocument("cid-008", "method-revoked",
			"whose verification method states a revoked time in the past", "verification method revoked:"))
	registerFailingOnly("CID-009", noHTTPSBinding,
		counterpartyDocument("cid-009", "method-expired",
			"whose verification method states an expires time in the past", "verification method expired:"))
	registerFailingOnly("CID-010",
		"The issuer accepts ES256 key proofs only, so every Credential it issues is bound to a P-256 key and no presentation the verifier allows is proved by a P-384 Multikey.",
		failing("p384-prefix-with-a-short-key",
			presented+"It POSTs a verifiable presentation whose holder and verificationMethod are a did:key whose Multikey starts with the P-384 prefix 0x8124 and continues with 48 bytes, one byte short of a compressed P-384 public key.",
			func(_ *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
				multikey, err := shortP384Multikey()
				if err != nil {
					return nil, err
				}
				did := "did:key:" + multikey
				return presentAs(holder, did, did+"#"+multikey, nil, audience, nonce)
			}, "compressed key must be 49 bytes, got 48"))
}

// register records a requirement the conformant presentation demonstrates.
// failing is its failing scenario, or nil with the reason there is none.
func register(id, passingName, passingDescription string, failing *capture.Scenario, noFailing string) {
	entry := capture.Entry{
		Passing: &capture.Scenario{
			Name:        passingName,
			Description: passingDescription,
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return present(ctx, env, own, "", "")
			},
		},
	}
	if failing != nil {
		entry.Failing = []*capture.Scenario{failing}
	} else {
		entry.Unavailable = map[conformance.ArtefactKind]string{conformance.KindFailing: noFailing}
	}
	capture.Register(id, entry)
}

// registerFailingOnly records a requirement no presentation the verifier
// allows can demonstrate, with the reason.
func registerFailingOnly(id, noPassing string, failing *capture.Scenario) {
	capture.Register(id, capture.Entry{
		Failing:     []*capture.Scenario{failing},
		Unavailable: map[conformance.ArtefactKind]string{conformance.KindPassing: noPassing},
	})
}

// failing is a failing scenario: the presentation from presentation must be
// denied with a reason that contains detail. The verifier reports every
// failure of a presentation's Data Integrity proof under the reason code
// vp_token_signature_invalid, with the error as the reason message.
func failing(name, description string, presentation build, detail string) *capture.Scenario {
	refusals[name] = refusal{build: presentation, detail: detail}
	return &capture.Scenario{
		Name:        name,
		Description: description,
		Actor:       conformance.ActorConformanceClient,
		Expected:    conformance.OutcomeRejected,
		Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
			return present(ctx, env, presentation, "vp_token_signature_invalid", detail)
		},
	}
}

// present answers a fresh ldp_vc request with the presentation from
// presentation and returns the verifier's decision.
func present(ctx context.Context, env *capture.Env, presentation build, rejectedWith, detail string) (conformance.ArtefactOutcome, error) {
	holder, err := capture.IssueLDPVCHolder(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Credential: capture.LDPVCQuery()})
	if err != nil {
		return "", err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", err
	}
	nonce := object.Claim("nonce")
	if nonce == "" {
		return "", fmt.Errorf("request object carries no nonce")
	}
	secured, err := presentation(env, holder, object.Claim("client_id"), nonce)
	if err != nil {
		return "", err
	}
	vpToken, err := capture.LDPVPToken(secured)
	if err != nil {
		return "", err
	}
	return capture.PresentationDecision(ctx, env, object, requestID, vpToken, rejectedWith, detail)
}

// own is the conformant presentation: the holder's own DID and key.
func own(_ *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
	return holder.Present(audience, nonce)
}

// altered is the conformant presentation changed after its proof was made.
func altered(change func(presentation map[string]any)) build {
	return func(env *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
		presentation, err := own(env, holder, audience, nonce)
		if err != nil {
			return nil, err
		}
		change(presentation)
		return presentation, nil
	}
}

// notAURL is the conformant presentation with the verificationMethod of its
// proof replaced by key-1. The replacement is made after the proof, because
// a proof whose verificationMethod is not a URL cannot be made.
var notAURL = altered(func(presentation map[string]any) {
	if proof, isObject := presentation["proof"].(map[string]any); isObject {
		proof["verificationMethod"] = "key-1"
	}
})

// presentAs has the holder key make the proof of a presentation that names
// holderID as its holder and verificationMethod in its proof. publicJWK is
// the holder key's own public JWK when nil.
func presentAs(holder *capture.LDPVCHolder, holderID, verificationMethod string, publicJWK map[string]any, audience, nonce string) (map[string]any, error) {
	if publicJWK == nil {
		holderJWK, err := holder.Key.PublicJWK()
		if err != nil {
			return nil, err
		}
		publicJWK = holderJWK
	}
	return holder.PresentAs(holderID, verificationMethod, publicJWK, audience, nonce)
}

// counterpartyDocument is the failing scenario of a requirement that needs a
// published controlled identifier document. The counterparty serves, for the
// holder key's public JWK in the URL, a document that breaks one rule; the
// presentation names that URL as its holder and the document's one
// verification method in its proof, which the holder key really makes.
func counterpartyDocument(scenario, name, defect, detail string) *capture.Scenario {
	registered := failing(name,
		presented+"It POSTs a verifiable presentation whose proof, made by that key, names a verification method in a controlled identifier document the counterparty serves over https for the key: a document "+defect+".",
		func(env *capture.Env, holder *capture.LDPVCHolder, audience, nonce string) (map[string]any, error) {
			if env.CounterpartyURL == "" {
				return nil, fmt.Errorf("this run has no counterparty")
			}
			documentURL, err := holder.CounterpartyDocumentURL(env.CounterpartyURL, scenario)
			if err != nil {
				return nil, err
			}
			return presentAs(holder, documentURL, documentURL+"#key-1", nil, audience, nonce)
		}, detail)
	recorded := refusals[name]
	recorded.counterparty = scenario
	refusals[name] = recorded
	return registered
}

// shortP384Multikey returns a Multikey that starts with the P-384 prefix
// 0x8124 and carries 48 bytes, the compressed encoding of a fresh P-384
// public key without its last byte (Controlled Identifiers v1.0 Section
// 2.2.2 requires 49).
func shortP384Multikey() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", err
	}
	compressed := elliptic.MarshalCompressed(elliptic.P384(), key.X, key.Y)
	return "z" + base58btc(append([]byte{0x81, 0x24}, compressed[:len(compressed)-1]...)), nil
}

// base58btc encodes raw in the base-58-btc alphabet, which the Multibase
// header z announces (Controlled Identifiers v1.0 Section 2.4).
func base58btc(raw []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	value := new(big.Int).SetBytes(raw)
	base := big.NewInt(58)
	remainder := new(big.Int)
	var encoded []byte
	for value.Sign() > 0 {
		value.DivMod(value, base, remainder)
		encoded = append(encoded, alphabet[remainder.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		encoded = append(encoded, alphabet[0])
	}
	for left, right := 0, len(encoded)-1; left < right; left, right = left+1, right-1 {
		encoded[left], encoded[right] = encoded[right], encoded[left]
	}
	return string(encoded)
}
