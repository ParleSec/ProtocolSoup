package oid4vci

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	intcose "github.com/ParleSec/ProtocolSoup/internal/cose"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/go-chi/chi/v5"
)

// TestIssuerKeepsNoIssuedCredential issues an mso_mdoc and an SD-JWT VC from
// an issuer that has a data directory, then reads every file under it.
// OID4VCI 1.0 Section 15.3: "After Issuance, Credential Issuers SHOULD NOT
// store the Issuer-signed Credentials if they contain privacy-sensitive
// data." Section 15.4.1: "Credential Issuers specifically SHOULD discard
// values that can be used in collusion with a Verifier to track a user, such
// as the Issuer's signature or cryptographic key material to which an issued
// credential was bound to."
func TestIssuerKeepsNoIssuedCredential(t *testing.T) {
	dataDir := t.TempDir()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	testPlugin := NewPlugin()
	if err := testPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL: "http://localhost:8080",
		DataDir: dataDir,
		KeySet:  keySet,
		MockIdP: mockidp.NewMockIdP(keySet),
	}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}
	t.Cleanup(func() { _ = testPlugin.Shutdown(context.Background()) })
	router := chi.NewRouter()
	router.Route("/oid4vci", func(r chi.Router) {
		testPlugin.RegisterRoutes(r)
	})
	testPlugin.RegisterOriginRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()

	// mso_mdoc bound to a device key.
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{mdocConfigurationID},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	walletUserID := asString(t, offerPayload["wallet_user_id"])
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
	deviceKey, err := crypto.LoadOrCreateDeviceKey(filepath.Join(t.TempDir(), "device_key.pem"))
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	mdocResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": mdocConfigurationID,
			"format":                      "mso_mdoc",
			"proofs": map[string]interface{}{
				"jwt": []string{createECDeviceProof(t, deviceKey, fetchCNonce(t, server.URL, accessToken), walletUserID, testIssuerAudience)},
			},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, mdocResp, http.StatusOK)
	mdocCredential := asString(t, firstCredential(t, decodeJSONMap(t, mdocResp)))
	mdocBytes, err := base64.RawURLEncoding.DecodeString(mdocCredential)
	if err != nil {
		t.Fatalf("decode issued IssuerSigned: %v", err)
	}
	issuerSigned, err := mdoc.DecodeIssuerSigned(mdocBytes)
	if err != nil {
		t.Fatalf("DecodeIssuerSigned: %v", err)
	}
	msoBytes, _, err := mdoc.ParseIssuerAuth(issuerSigned.IssuerAuth)
	if err != nil {
		t.Fatalf("ParseIssuerAuth: %v", err)
	}
	mso, err := mdoc.DecodeMSOBytes(msoBytes)
	if err != nil {
		t.Fatalf("DecodeMSOBytes: %v", err)
	}
	boundKey, err := intcose.COSEKeyToECPublicKey(mso.DeviceKeyInfo.DeviceKey)
	if err != nil {
		t.Fatalf("COSEKeyToECPublicKey: %v", err)
	}
	if !boundKey.Equal(&deviceKey.PublicKey) {
		t.Fatal("issued mso_mdoc is not bound to the device key in the proof")
	}

	// SD-JWT VC.
	sdJWTToken, sdJWTSubject, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	sdJWTResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": identifier,
			"proofs": map[string]interface{}{
				"jwt": []string{createWalletProofJWT(t, fetchCNonce(t, server.URL, sdJWTToken), sdJWTSubject, testIssuerAudience)},
			},
		},
		map[string]string{"Authorization": "Bearer " + sdJWTToken},
	)
	assertStatus(t, sdJWTResp, http.StatusOK)
	sdJWTCredential := asString(t, firstCredential(t, decodeJSONMap(t, sdJWTResp)))
	issuerSignedJWT := strings.SplitN(sdJWTCredential, "~", 2)[0]
	jwtParts := strings.Split(issuerSignedJWT, ".")
	if len(jwtParts) != 3 {
		t.Fatalf("issued SD-JWT VC has %d JWT segments", len(jwtParts))
	}

	devicePoint, err := deviceKey.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode device public key: %v", err)
	}
	deviceKeyX := devicePoint[1:33]
	traces := map[string][]byte{
		"the issued mso_mdoc":                     []byte(mdocCredential),
		"the issued mso_mdoc as CBOR":             mdocBytes,
		"the mso_mdoc device key":                 deviceKeyX,
		"the mso_mdoc device key as a JWK member": []byte(base64.RawURLEncoding.EncodeToString(deviceKeyX)),
		"the issued SD-JWT VC":                    []byte(issuerSignedJWT),
		"the SD-JWT VC issuer signature":          []byte(jwtParts[2]),
	}
	files := 0
	err = filepath.WalkDir(dataDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		files++
		content, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for what, trace := range traces {
			if bytes.Contains(content, trace) {
				t.Errorf("%s holds %s", path, what)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read data directory: %v", err)
	}
	if files == 0 {
		t.Fatal("the issuer wrote nothing to its data directory, so this test read nothing")
	}
}
