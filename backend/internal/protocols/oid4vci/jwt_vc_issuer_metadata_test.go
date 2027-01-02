package oid4vci

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/go-chi/chi/v5"
)

// fetchJWTVCIssuerMetadata asks for path of the origin, which is answered by
// the routes the plugin registers there and under its mount.
func fetchJWTVCIssuerMetadata(t *testing.T, p *Plugin, path string) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	router := chi.NewRouter()
	router.Route("/oid4vci", func(r chi.Router) {
		p.RegisterRoutes(r)
	})
	p.RegisterOriginRoutes(router)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	var document map[string]json.RawMessage
	if rr.Code == http.StatusOK {
		if err := json.Unmarshal(rr.Body.Bytes(), &document); err != nil {
			t.Fatalf("decode JWT VC Issuer Metadata: %v", err)
		}
	}
	return rr, document
}

// SD-JWT VC draft 11 Section 5: the configuration is at the location formed
// by inserting /.well-known/jwt-vc-issuer between the host and the path of
// the iss value, is returned as application/json, names the issuer, and
// "MUST include either jwks_uri or jwks ... but not both."
func TestJWTVCIssuerMetadataIsServedAtTheIssuersWellKnownLocation(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	rr, document := fetchJWTVCIssuerMetadata(t, env.Plugin, env.Plugin.jwtVCIssuerMetadataPath())
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status = %d, Content-Type = %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	var issuer string
	if err := json.Unmarshal(document["issuer"], &issuer); err != nil || issuer != env.Plugin.issuerID() {
		t.Fatalf("issuer = %s, want %q", document["issuer"], env.Plugin.issuerID())
	}
	if _, byValue := document["jwks"]; !byValue {
		t.Fatal("the configuration must carry the keys in jwks")
	}
	if _, byReference := document["jwks_uri"]; byReference {
		t.Fatal("the configuration must not carry both jwks and jwks_uri")
	}

	for _, path := range []string{jwtVCIssuerWellKnown, jwtVCIssuerWellKnown + "/someone-else", "/oid4vci" + jwtVCIssuerWellKnown} {
		if path == env.Plugin.jwtVCIssuerMetadataPath() {
			continue
		}
		if rr, _ := fetchJWTVCIssuerMetadata(t, env.Plugin, path); rr.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, rr.Code)
		}
	}
}

// SD-JWT VC draft 11 Section 3.5 defines two Issuer Signature Mechanisms, the
// chain in x5c and JWT VC Issuer Metadata. Every SD-JWT VC this Issuer signs
// must validate by both, and both must lead to the same key.
func TestEverySDJWTVCValidatesByBothIssuerSignatureMechanisms(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	_, document := fetchJWTVCIssuerMetadata(t, env.Plugin, env.Plugin.jwtVCIssuerMetadataPath())
	var metadataIssuer string
	var keys crypto.JWKS
	if err := json.Unmarshal(document["issuer"], &metadataIssuer); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(document["jwks"], &keys); err != nil {
		t.Fatal(err)
	}

	for id, wantStatus := range map[string]bool{"UniversityDegreeCredentialSDJWT": false, "UniversityDegreeCredentialSDJWTHAIP": true} {
		t.Run(id, func(t *testing.T) {
			configuration := env.Plugin.credentialConfigurations[id]
			if !reflect.DeepEqual(configuration.CredentialSigningAlgs, []interface{}{"ES256"}) {
				t.Fatalf("advertised credential signing algorithms = %v, want [ES256]", configuration.CredentialSigningAlgs)
			}
			issued, err := (&sdJWTCredentialIssuerDriver{plugin: env.Plugin}).IssueCredential(
				"wallet-subject", configuration, &walletIdentity{GivenName: "Alice", FamilyName: "Holder"}, nil)
			if err != nil {
				t.Fatalf("IssueCredential: %v", err)
			}
			envelope, err := vc.ParseSDJWTEnvelope(issued.Credential.(string))
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
			if err != nil {
				t.Fatal(err)
			}
			if decoded.Header["alg"] != "ES256" || decoded.Header["typ"] != "dc+sd-jwt" {
				t.Fatalf("header = %v", decoded.Header)
			}

			// X.509: leaf first, no trust anchor, chaining to the Issuer's root.
			chain, err := crypto.ParseX5CCertificateChain(decoded.Header["x5c"])
			if err != nil {
				t.Fatalf("x5c: %v", err)
			}
			if len(chain) != 1 || chain[0].IsCA {
				t.Fatalf("x5c must carry the end-entity certificate and not the trust anchor, got %d certificates", len(chain))
			}
			if _, err := crypto.ValidateCertificateChainAgainstRoots(chain, env.Plugin.mdocPKI.TrustAnchors(), time.Now()); err != nil {
				t.Fatalf("x5c does not chain to the Issuer's trust anchor: %v", err)
			}

			// JWT VC Issuer Metadata: issuer equals iss, kid selects one key.
			if decoded.Payload["iss"] != metadataIssuer {
				t.Fatalf("iss = %v, JWT VC Issuer Metadata issuer = %q", decoded.Payload["iss"], metadataIssuer)
			}
			var selected []crypto.JWK
			for _, key := range keys.Keys {
				if key.Kid != "" && key.Kid == decoded.Header["kid"] {
					selected = append(selected, key)
				}
			}
			if len(selected) != 1 {
				t.Fatalf("kid %v selects %d keys in the JWT VC Issuer Metadata, want 1", decoded.Header["kid"], len(selected))
			}
			publicKey, err := selected[0].ToPublicKey()
			if err != nil {
				t.Fatal(err)
			}
			if valid, err := crypto.VerifySignatureWithKey(envelope.IssuerSignedJWT, publicKey); err != nil || !valid {
				t.Fatalf("the signature does not verify under the JWT VC Issuer Metadata key: valid=%v err=%v", valid, err)
			}
			if valid, err := crypto.VerifySignatureWithKey(envelope.IssuerSignedJWT, chain[0].PublicKey); err != nil || !valid {
				t.Fatalf("the signature does not verify under the x5c end-entity key: valid=%v err=%v", valid, err)
			}

			if _, hasStatus := decoded.Payload["status"]; hasStatus != wantStatus {
				t.Fatalf("status claim present = %v, want %v", hasStatus, wantStatus)
			}
		})
	}
}

// TestJWTVCIssuerMetadataKeepsRetiredDocumentSignerKey checks that an SD-JWT VC
// signed before the document signer was replaced still validates by JWT VC
// Issuer Metadata afterwards: its kid selects the retired key, while a
// credential issued after the replacement selects the new one.
func TestJWTVCIssuerMetadataKeepsRetiredDocumentSignerKey(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	configuration := env.Plugin.credentialConfigurations["UniversityDegreeCredentialSDJWT"]
	issue := func() string {
		t.Helper()
		issued, err := (&sdJWTCredentialIssuerDriver{plugin: env.Plugin}).IssueCredential(
			"wallet-subject", configuration, &walletIdentity{GivenName: "Alice", FamilyName: "Holder"}, nil)
		if err != nil {
			t.Fatalf("IssueCredential: %v", err)
		}
		envelope, err := vc.ParseSDJWTEnvelope(issued.Credential.(string))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := decoded.Header["kid"].(string)
		return kid
	}

	before := issue()
	original, err := env.Plugin.documentSigner()
	if err != nil {
		t.Fatal(err)
	}
	// Ask for a signer at the first instant the original certificate no longer
	// covers an MSO signed then, which replaces it.
	due := original.Certificate.NotAfter.Add(-msoValidity + time.Second)
	if replacement, err := env.Plugin.mdocPKI.DocumentSigner(due); err != nil || replacement.Certificate.Equal(original.Certificate) {
		t.Fatalf("document signer was not replaced: %v", err)
	}
	after := issue()
	if before == after {
		t.Fatal("credentials issued before and after the replacement carry the same kid")
	}

	_, document := fetchJWTVCIssuerMetadata(t, env.Plugin, env.Plugin.jwtVCIssuerMetadataPath())
	var keys crypto.JWKS
	if err := json.Unmarshal(document["jwks"], &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys.Keys) != 2 || keys.Keys[0].Kid != after || keys.Keys[1].Kid != before {
		t.Fatalf("jwks kids = %d keys, want the current key then the retired key", len(keys.Keys))
	}
}

// TestJWTVCIssuerMetadataPublishesTheNextKeyBeforeItSigns checks the order a
// recipient that caches this document depends on. The document is served with
// Cache-Control max-age=3600, so the next document signer's key has to be in
// it longer than that before a credential carries its kid.
func TestJWTVCIssuerMetadataPublishesTheNextKeyBeforeItSigns(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	if lead := mdoc.DefaultPKIParams(env.Plugin.issuerID()).DSLeadTime; lead <= time.Hour {
		t.Fatalf("document signer lead time %s does not exceed the hour this document may be cached for", lead)
	}
	original, err := env.Plugin.documentSigner()
	if err != nil {
		t.Fatal(err)
	}
	// Bring the PKI to the start of the lead time, which generates the next
	// signer without bringing it into use.
	leadStart := original.Certificate.NotAfter.Add(-msoValidity - time.Hour)
	if _, err := env.Plugin.mdocPKI.DocumentSigner(leadStart); err != nil {
		t.Fatal(err)
	}

	_, document := fetchJWTVCIssuerMetadata(t, env.Plugin, env.Plugin.jwtVCIssuerMetadataPath())
	var keys crypto.JWKS
	if err := json.Unmarshal(document["jwks"], &keys); err != nil {
		t.Fatal(err)
	}
	current := sdJWTVCSignerJWK(original.Certificate).Kid
	if len(keys.Keys) != 2 || keys.Keys[0].Kid != current || keys.Keys[1].Kid == current {
		t.Fatalf("jwks holds %d keys, want the key in use then the next key", len(keys.Keys))
	}
	stillSigning, err := env.Plugin.documentSigner()
	if err != nil || !stillSigning.Certificate.Equal(original.Certificate) {
		t.Fatalf("the next key signed before the key in use was due (err %v)", err)
	}
}

// TestIACARootsAndLinkCertificatesArePublished checks the two documents a
// relying party follows an IACA re-key with: every current root, and the link
// certificate the replaced root issued for its replacement (ISO/IEC 18013-5
// clause B.1.3). It also checks that each root's CRL is served at the
// distribution point its certificate names.
func TestIACARootsAndLinkCertificatesArePublished(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	fetch := func(path string) []*x509.Certificate {
		t.Helper()
		resp, err := http.Get(env.Server.URL + "/oid4vci" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		if contentType := resp.Header.Get("Content-Type"); contentType != "application/pem-certificate-chain" {
			t.Errorf("GET %s Content-Type = %q, want application/pem-certificate-chain", path, contentType)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return nil
		}
		certs, err := mdoc.TrustAnchorCertificatesFromPEM(body)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return certs
	}

	original := env.Plugin.mdocPKI.IACACertificate()
	if roots := fetch("/iaca/roots"); len(roots) != 1 || !roots[0].Equal(original) {
		t.Fatalf("%d roots published, want the one IACA root", len(roots))
	}
	if links := fetch("/iaca/link-certificates"); len(links) != 0 {
		t.Fatalf("%d link certificates published before any re-key, want 0", len(links))
	}

	// Bring the PKI to the start of the root's lead time.
	params := mdoc.DefaultPKIParams(env.Plugin.issuerID())
	leadStart := original.NotBefore.Add(params.IACAUsagePeriod - params.IACALeadTime)
	if _, err := env.Plugin.mdocPKI.DocumentSigner(leadStart); err != nil {
		t.Fatal(err)
	}
	roots := fetch("/iaca/roots")
	links := fetch("/iaca/link-certificates")
	if len(roots) != 2 || !roots[0].Equal(original) || len(links) != 1 {
		t.Fatalf("%d roots and %d link certificates published after the re-key, want 2 and 1", len(roots), len(links))
	}
	if err := links[0].CheckSignatureFrom(original); err != nil {
		t.Errorf("the published link certificate is not signed by the replaced root: %v", err)
	}
	if !bytes.Equal(links[0].RawSubjectPublicKeyInfo, roots[1].RawSubjectPublicKeyInfo) {
		t.Error("the published link certificate does not certify the new root's key")
	}

	for _, root := range roots {
		path, isIssuerURI := strings.CutPrefix(root.CRLDistributionPoints[0], env.Plugin.issuerID())
		if !isIssuerURI {
			t.Fatalf("distribution point %q is not under the issuer", root.CRLDistributionPoints[0])
		}
		resp, err := http.Get(env.Server.URL + "/oid4vci" + path)
		if err != nil {
			t.Fatal(err)
		}
		der, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CRL at %s: status %d err %v", path, resp.StatusCode, err)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := crl.CheckSignatureFrom(root); err != nil {
			t.Errorf("the CRL at a root's distribution point is not signed by that root: %v", err)
		}
	}
	resp, err := http.Get(env.Server.URL + "/oid4vci/crl/no-such-root.crl")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("CRL for a distribution point no root names = %d, want 404", resp.StatusCode)
	}
}

// TestDocumentSignerIsReplacedBeforeAnMSOCanOutliveIt ties the issuer's
// replacement rule to what it signs: the PKI is configured with the longest
// validity of anything the document signer signs.
func TestDocumentSignerIsReplacedBeforeAnMSOCanOutliveIt(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	original, err := env.Plugin.documentSigner()
	if err != nil {
		t.Fatal(err)
	}
	longest := max(msoValidity, jwtCredentialLifetime)
	lastCovered := original.Certificate.NotAfter.Add(-longest)
	if signer, err := env.Plugin.mdocPKI.DocumentSigner(lastCovered); err != nil || !signer.Certificate.Equal(original.Certificate) {
		t.Fatalf("replaced while the certificate still covered the longest-lived credential: %v", err)
	}
	if signer, err := env.Plugin.mdocPKI.DocumentSigner(lastCovered.Add(time.Second)); err != nil || signer.Certificate.Equal(original.Certificate) {
		t.Fatalf("not replaced once the longest-lived credential would outlive the certificate: %v", err)
	}
}
