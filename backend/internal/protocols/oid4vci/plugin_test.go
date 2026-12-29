package oid4vci

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

const testIssuerAudience = "http://localhost:8080/oid4vci"

func TestIssuerInitiatedOfferTracksRealLifecycle(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	offerResp := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
	}, map[string]string{"X-Looking-Glass-Session": "issuer-session"})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	issuerState := asString(t, offer["issuer_state"])
	statusURI, err := url.Parse(asString(t, offer["status_uri"]))
	if err != nil {
		t.Fatalf("parse status_uri: %v", err)
	}

	readStatus := func() map[string]interface{} {
		resp, err := http.Get(env.Server.URL + statusURI.Path)
		if err != nil {
			t.Fatalf("get issuer-initiated status: %v", err)
		}
		assertStatus(t, resp, http.StatusOK)
		return decodeJSONMap(t, resp)
	}
	if got := asString(t, readStatus()["status"]); got != issuerInitiatedStatusWaitingForWallet {
		t.Fatalf("initial status = %q, want %q", got, issuerInitiatedStatusWaitingForWallet)
	}

	transaction, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		issuerState,
		"attested-wallet",
		[]string{"MobileDrivingLicenceMsoMdocHAIP"},
	)
	if err != nil {
		t.Fatalf("accept issuer_state: %v", err)
	}
	if transaction.SessionID != "issuer-session" {
		t.Fatalf("session ID = %q, want issuer-session", transaction.SessionID)
	}
	if got := asString(t, readStatus()["status"]); got != issuerInitiatedStatusAuthorizationRequestReceived {
		t.Fatalf("PAR status = %q, want %q", got, issuerInitiatedStatusAuthorizationRequestReceived)
	}
	// Multi-client happy flow reuses the same issuer_state for a
	// consecutive second client. The offer context stays redeemable until TTL.
	second, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		issuerState,
		"attested-wallet-2",
		[]string{"MobileDrivingLicenceMsoMdocHAIP"},
	)
	if err != nil {
		t.Fatalf("second-client issuer_state reuse: %v", err)
	}
	if second.ClientID != "attested-wallet-2" {
		t.Fatalf("second client ID = %q, want attested-wallet-2", second.ClientID)
	}

	env.Plugin.updateIssuerInitiatedTransaction(issuerState, issuerInitiatedStatusTokenIssued)
	if got := asString(t, readStatus()["status"]); got != issuerInitiatedStatusTokenIssued {
		t.Fatalf("token status = %q, want %q", got, issuerInitiatedStatusTokenIssued)
	}
	env.Plugin.updateIssuerInitiatedTransaction(issuerState, issuerInitiatedStatusCredentialIssued)
	completed := readStatus()
	if got := asString(t, completed["status"]); got != issuerInitiatedStatusCredentialIssued {
		t.Fatalf("terminal status = %q, want %q", got, issuerInitiatedStatusCredentialIssued)
	}
	if terminal, ok := completed["terminal"].(bool); !ok || !terminal {
		t.Fatalf("terminal = %v, want true", completed["terminal"])
	}
}

// A wallet that redeems an issuer-initiated Credential Offer names no Looking
// Glass session. Its pushed authorization, Token and Credential Requests are
// recorded, in full, in the session the offer was created from, and a request
// that belongs to no such offer is recorded nowhere.
func TestIssuerInitiatedOfferRecordsWalletExchangesInOfferSession(t *testing.T) {
	caKey, caCert, caCertDER := generateTestCA(t, "Client Attestation Test CA")
	t.Setenv("OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM", pemEncodeCert(caCertDER))
	env := newTestEnvironment(t)
	defer env.Server.Close()

	session, ownerToken, err := env.LookingGlass.CreateSession("oid4vci", "oid4vci-issuer-initiated")
	if err != nil {
		t.Fatal(err)
	}
	exchanges := func() []lookingglass.CapturedExchange {
		t.Helper()
		snapshot, authorized := env.LookingGlass.AuthorizedSessionSnapshot(session.ID, ownerToken)
		if !authorized {
			t.Fatal("session snapshot was refused")
		}
		var captured []lookingglass.CapturedExchange
		for _, event := range snapshot.Events {
			if event.Type != lookingglass.EventTypeHTTPExchange {
				continue
			}
			exchange, ok := event.Data["exchange"].(lookingglass.CapturedExchange)
			if !ok {
				t.Fatalf("http.exchange event data = %#v", event.Data)
			}
			captured = append(captured, exchange)
		}
		return captured
	}

	offerResp := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	}, map[string]string{"X-Looking-Glass-Session": session.ID})
	assertStatus(t, offerResp, http.StatusCreated)
	issuerState := asString(t, decodeJSONMap(t, offerResp)["issuer_state"])

	attesterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attesterLeafDER := issueLeafCertificate(t, caKey, caCert, attesterKey, "Attester Leaf")
	instanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "offer-session-wallet"
	const redirectURI = "https://wallet.example/callback"
	attestationJWT := buildClientAttestationJWT(
		t, attesterKey, attesterLeafDER, caCertDER, clientID,
		crypto.JWKFromECPublicKey(&instanceKey.PublicKey, "instance-key"),
		time.Now().Add(5*time.Minute),
	)
	attestationHeaders := func(jti string) map[string]string {
		return map[string]string{
			headerClientAttestation:    attestationJWT,
			headerClientAttestationPoP: buildClientAttestationPoPJWT(t, instanceKey, env.Plugin.issuerID(), jti, time.Now()),
		}
	}
	details := mustMarshalJSON(t, []map[string]interface{}{{
		"type":                        "openid_credential",
		"credential_configuration_id": "UniversityDegreeCredential",
		"locations":                   []string{env.Plugin.issuerID()},
	}})
	parForm := func(state string) url.Values {
		return url.Values{
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"code_challenge":        {strings.Repeat("A", 43)},
			"code_challenge_method": {"S256"},
			"authorization_details": {details},
			"issuer_state":          {state},
		}
	}

	// A request for an issuer_state this issuer never created is nobody's.
	unknownResp := postFormWithHeaders(t, env.Server.URL+"/oid4vci/par", parForm("not-an-offer"), attestationHeaders("pop-unknown"))
	assertStatus(t, unknownResp, http.StatusBadRequest)
	_ = decodeJSONMap(t, unknownResp)
	if captured := exchanges(); len(captured) != 0 {
		t.Fatalf("a request for an unknown issuer_state was recorded: %#v", captured)
	}

	// A pushed authorization request the issuer refuses is recorded like one
	// it accepts: this one carries no client attestation.
	refusedResp := postFormWithHeaders(t, env.Server.URL+"/oid4vci/par", parForm(issuerState), nil)
	assertStatus(t, refusedResp, http.StatusUnauthorized)
	_ = decodeJSONMap(t, refusedResp)

	parHeaders := attestationHeaders("pop-par")
	parResp := postFormWithHeaders(t, env.Server.URL+"/oid4vci/par", parForm(issuerState), parHeaders)
	assertStatus(t, parResp, http.StatusCreated)
	requestURI := asString(t, decodeJSONMap(t, parResp)["request_uri"])

	// The authorization endpoint belongs to the OIDC plugin; this is the code
	// it issues for that pushed request.
	authCode, err := env.IDP.CreateAuthorizationCode(clientID, "alice", redirectURI, "", "", "", "", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := env.IDP.BindCredentialAuthorizationDetails(authCode.Code, []string{"UniversityDegreeCredential"}); err != nil {
		t.Fatal(err)
	}
	if err := env.IDP.BindAuthorizationCodeIssuerState(authCode.Code, issuerState); err != nil {
		t.Fatal(err)
	}

	tokenResp := postFormWithHeaders(t, env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {authCode.Code},
		"client_id":    {clientID},
		"redirect_uri": {redirectURI},
	}, attestationHeaders("pop-token"))
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	credentialIdentifier := credentialIdentifierFromTokenResponse(t, tokenPayload)

	proofJWT := createWalletProofJWT(t, fetchCNonce(t, env.Server.URL, accessToken), "offer-session", testIssuerAudience)
	credentialResp := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/credential", map[string]interface{}{
		"credential_identifier": credentialIdentifier,
		"proofs":                map[string]interface{}{"jwt": []string{proofJWT}},
	}, map[string]string{"Authorization": "Bearer " + accessToken})
	assertStatus(t, credentialResp, http.StatusOK)
	credential := asString(t, firstCredential(t, decodeJSONMap(t, credentialResp)))

	// A pre-authorized grant belongs to no issuer-initiated offer.
	_, _, _, _ = issuePreAuthorizedGrantWithAuthorizationDetails(
		t, env.Server.URL, []string{"UniversityDegreeCredential"}, []string{"UniversityDegreeCredential"},
	)

	captured := exchanges()
	if len(captured) != 4 {
		t.Fatalf("recorded %d exchanges, want the refused and accepted pushed authorization requests, the Token Request and the Credential Request: %#v", len(captured), captured)
	}
	for index, want := range []struct {
		url    string
		status int
	}{
		{"/oid4vci/par", http.StatusUnauthorized},
		{"/oid4vci/par", http.StatusCreated},
		{"/oid4vci/token", http.StatusOK},
		{"/oid4vci/credential", http.StatusOK},
	} {
		got := captured[index]
		if got.Request.Method != http.MethodPost || got.Request.URL != want.url || got.Response.Status != want.status || got.SessionID != session.ID {
			t.Fatalf("exchange %d = %s %s -> %d in session %q, want POST %s -> %d", index, got.Request.Method, got.Request.URL, got.Response.Status, got.SessionID, want.url, want.status)
		}
		for name, payload := range map[string]*lookingglass.CapturedPayload{"request": got.Request.Body, "response": got.Response.Body} {
			if payload == nil || payload.Data == "" || payload.Truncated {
				t.Fatalf("exchange %d %s body = %#v, want it in full", index, name, payload)
			}
		}
	}

	par := captured[1]
	if got := par.Request.Headers[http.CanonicalHeaderKey(headerClientAttestation)]; len(got) != 1 || got[0] != attestationJWT {
		t.Fatalf("recorded Client Attestation = %v, want the JWT the wallet sent", got)
	}
	if got := par.Request.Headers[http.CanonicalHeaderKey(headerClientAttestationPoP)]; len(got) != 1 || got[0] != parHeaders[headerClientAttestationPoP] {
		t.Fatalf("recorded Client Attestation PoP = %v, want the JWT the wallet sent", got)
	}
	if par.Request.Body.Data != parForm(issuerState).Encode() {
		t.Fatalf("recorded pushed authorization request body = %q", par.Request.Body.Data)
	}
	if !strings.Contains(par.Response.Body.Data, requestURI) {
		t.Fatalf("recorded pushed authorization response = %q, want request_uri %q", par.Response.Body.Data, requestURI)
	}
	if token := captured[2]; !strings.Contains(token.Request.Body.Data, authCode.Code) ||
		!strings.Contains(token.Response.Body.Data, accessToken) ||
		!strings.Contains(token.Response.Body.Data, credentialIdentifier) {
		t.Fatalf("recorded token exchange = %q -> %q", token.Request.Body.Data, token.Response.Body.Data)
	}
	if issued := captured[3]; !strings.Contains(issued.Request.Body.Data, credentialIdentifier) ||
		!strings.Contains(issued.Request.Body.Data, proofJWT) ||
		!strings.Contains(issued.Response.Body.Data, credential) ||
		issued.Request.Headers["Authorization"][0] != "Bearer "+accessToken {
		t.Fatalf("recorded credential exchange = %q -> %q", issued.Request.Body.Data, issued.Response.Body.Data)
	}
}

func TestIssuerInitiatedOfferDeliversToWalletCredentialOfferEndpoint(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	var receivedOffer string
	wallet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("wallet endpoint method = %s, want GET", r.Method)
		}
		receivedOffer = r.URL.Query().Get("credential_offer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"received"}`))
	}))
	defer wallet.Close()

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
		"credential_offer_endpoint":    wallet.URL + "/credential_offer",
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	if delivered, ok := offer["credential_offer_delivered"].(bool); !ok || !delivered {
		t.Fatalf("credential_offer_delivered = %v, want true", offer["credential_offer_delivered"])
	}
	if asString(t, offer["credential_offer_endpoint"]) != wallet.URL+"/credential_offer" {
		t.Fatalf("unexpected credential_offer_endpoint %v", offer["credential_offer_endpoint"])
	}
	if receivedOffer == "" {
		t.Fatal("wallet credential_offer_endpoint was not invoked with credential_offer")
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(receivedOffer), &parsed); err != nil {
		t.Fatalf("decode delivered credential_offer: %v", err)
	}
	if asString(t, parsed["credential_issuer"]) == "" {
		t.Fatal("delivered credential_offer missing credential_issuer")
	}
	if _, present := parsed["created_at"]; present {
		t.Fatal("delivered credential_offer must omit non-spec created_at")
	}
}

func TestIssuerInitiatedOfferDeliveryAcceptsRedirectWithoutFollowing(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	var hits int
	wallet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/after" {
			t.Fatal("issuer followed credential_offer_endpoint redirect")
		}
		if r.URL.Query().Get("credential_offer") == "" {
			t.Fatal("wallet credential_offer_endpoint missing credential_offer")
		}
		http.Redirect(w, r, "/after", http.StatusFound)
	}))
	defer wallet.Close()

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
		"credential_offer_endpoint":    wallet.URL + "/credential_offer",
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	if delivered, ok := offer["credential_offer_delivered"].(bool); !ok || !delivered {
		t.Fatalf("credential_offer_delivered = %v, want true", offer["credential_offer_delivered"])
	}
	if status, ok := offer["credential_offer_delivery_status"].(float64); !ok || int(status) != http.StatusFound {
		t.Fatalf("credential_offer_delivery_status = %v, want %d", offer["credential_offer_delivery_status"], http.StatusFound)
	}
	if hits != 1 {
		t.Fatalf("wallet endpoint hits = %d, want 1", hits)
	}
}

func TestIssuerInitiatedScopeIntersectsOfferedConfigurations(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	issuerState := asString(t, offer["issuer_state"])

	fromScope := env.Plugin.credentialConfigurationIDsForScope("vc:mdl")
	if len(fromScope) < 2 {
		t.Fatalf("scope vc:mdl mapped to %v, want both educational and HAIP mdoc configs", fromScope)
	}
	offered := env.Plugin.issuerInitiatedOfferedConfigurationIDs(issuerState)
	bound := intersectCredentialConfigurationIDs(fromScope, offered)
	if len(bound) != 1 || bound[0] != "MobileDrivingLicenceMsoMdocHAIP" {
		t.Fatalf("intersection = %v, want [MobileDrivingLicenceMsoMdocHAIP]", bound)
	}
	transaction, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		issuerState,
		"attested-wallet",
		bound,
	)
	if err != nil {
		t.Fatalf("accept intersected issuer_state: %v", err)
	}
	if len(transaction.CredentialConfigurationIDs) != 1 || transaction.CredentialConfigurationIDs[0] != "MobileDrivingLicenceMsoMdocHAIP" {
		t.Fatalf("bound configurations = %v", transaction.CredentialConfigurationIDs)
	}
}

func TestIssuerInitiatedOfferRejectsPrivateCredentialOfferEndpoint(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
		"credential_offer_endpoint":    "https://10.0.0.8/credential_offer",
	})
	assertStatus(t, offerResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, offerResp)
	if asString(t, payload["error"]) != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request", asString(t, payload["error"]))
	}
}

// The wallet's Credential Offer Endpoint is connected to only at a public
// address, and the address that is checked is the address that is connected
// to: a name that resolves to a public address when the endpoint is first
// looked up and to a loopback address when the connection is made is not
// connected to.
func TestIssuerInitiatedOfferDeliveryChecksTheAddressItConnectsTo(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	var lookups atomic.Int32
	var dialled atomic.Int32
	env.Plugin.offerEndpointGuard = outbound.Guard{
		Lookup: func(context.Context, string) ([]net.IPAddr, error) {
			if lookups.Add(1) == 1 {
				return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialled.Add(1)
			return nil, errors.New("no connection is made in this test")
		},
	}

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
		"credential_offer_endpoint":    "https://wallet.example/credential_offer",
	})
	assertStatus(t, offerResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, offerResp)
	if asString(t, payload["error"]) != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request", asString(t, payload["error"]))
	}
	if description := asString(t, payload["error_description"]); description != "credential_offer_endpoint "+outbound.ErrBlockedAddress.Error() {
		t.Fatalf("error_description = %q, want the refusal of the address", description)
	}
	if lookups.Load() != 2 {
		t.Fatalf("host was looked up %d times, want once before the request and once for the connection", lookups.Load())
	}
	if dialled.Load() != 0 {
		t.Fatalf("made %d connections, want none", dialled.Load())
	}
}

// Delivery to a wallet on the machine the issuer runs on is for a local run.
// A production issuer holds localhost to the same rule as any other host,
// whichever way it is written, and http is not accepted for it.
func TestIssuerInitiatedOfferDeliveryInProductionRefusesLocalEndpoints(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	config := env.Plugin.Config()
	config.Environment = "production"
	env.Plugin.SetConfig(config)

	var hits atomic.Int32
	wallet := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer wallet.Close()
	walletURL, err := url.Parse(wallet.URL)
	if err != nil {
		t.Fatalf("parse wallet URL: %v", err)
	}

	env.Plugin.offerEndpointGuard = outbound.Guard{
		Lookup: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, walletURL.Host)
		},
	}

	for _, endpoint := range []string{
		wallet.URL + "/credential_offer",
		"https://" + walletURL.Host + "/credential_offer",
		"https://localhost:" + walletURL.Port() + "/credential_offer",
		"https://wallet.localhost:" + walletURL.Port() + "/credential_offer",
		"https://[::1]:" + walletURL.Port() + "/credential_offer",
	} {
		offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
			"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
			"credential_offer_endpoint":    endpoint,
		})
		assertStatus(t, offerResp, http.StatusBadRequest)
		payload := decodeJSONMap(t, offerResp)
		if asString(t, payload["error"]) != "invalid_request" {
			t.Fatalf("%s: error = %q, want invalid_request", endpoint, asString(t, payload["error"]))
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the wallet on this machine received %d requests, want none", hits.Load())
	}
}

// Outside production, http is accepted only for a host that names this
// machine. A name that merely begins like a loopback address is not one.
func TestIssuerInitiatedOfferDeliveryRequiresHTTPSForOtherHosts(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	var lookups atomic.Int32
	env.Plugin.offerEndpointGuard = outbound.Guard{
		Lookup: func(context.Context, string) ([]net.IPAddr, error) {
			lookups.Add(1)
			return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
		},
	}

	for _, endpoint := range []string{
		"http://wallet.example/credential_offer",
		"http://127.wallet.example/credential_offer",
		"ftp://localhost/credential_offer",
	} {
		offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
			"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
			"credential_offer_endpoint":    endpoint,
		})
		assertStatus(t, offerResp, http.StatusBadRequest)
		payload := decodeJSONMap(t, offerResp)
		if description := asString(t, payload["error_description"]); !strings.Contains(description, "must use https://") {
			t.Fatalf("%s: error_description = %q, want the https requirement", endpoint, description)
		}
	}
	if lookups.Load() != 0 {
		t.Fatalf("looked up %d hosts, want none", lookups.Load())
	}
}

func TestIssuerInitiatedOfferAllowsConsecutiveClientReuseUntilExpiry(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	issuerState := asString(t, offer["issuer_state"])

	if _, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		issuerState,
		"client-1",
		[]string{"MobileDrivingLicenceMsoMdocHAIP"},
	); err != nil {
		t.Fatalf("client-1 accept: %v", err)
	}
	env.Plugin.updateIssuerInitiatedTransaction(issuerState, issuerInitiatedStatusCredentialIssued)

	// Suite second-client step appends ?dummy1=lorem&dummy2=ipsum to redirect_uri
	// and reuses the same issuer_state after client 1 has already obtained a credential.
	second, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		issuerState,
		"client-2",
		[]string{"MobileDrivingLicenceMsoMdocHAIP"},
	)
	if err != nil {
		t.Fatalf("client-2 reuse after credential_issued: %v", err)
	}
	if second.Status != issuerInitiatedStatusAuthorizationRequestReceived {
		t.Fatalf("status after client-2 PAR = %q, want %q", second.Status, issuerInitiatedStatusAuthorizationRequestReceived)
	}
	if second.ClientID != "client-2" {
		t.Fatalf("client ID = %q, want client-2", second.ClientID)
	}
}

func TestIssuerInitiatedOfferRejectsInjectedOrMismatchedIssuerState(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	if _, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		"attacker-injected",
		"attested-wallet",
		[]string{"MobileDrivingLicenceMsoMdocHAIP"},
	); err == nil {
		t.Fatal("unknown issuer_state was accepted")
	}

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/authorization-code", map[string]interface{}{
		"credential_configuration_ids": []string{"MobileDrivingLicenceMsoMdocHAIP"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	if _, err := env.Plugin.acceptIssuerInitiatedAuthorizationRequest(
		asString(t, offer["issuer_state"]),
		"attested-wallet",
		[]string{"UniversityDegreeCredentialSDJWTHAIP"},
	); err == nil {
		t.Fatal("issuer_state was accepted for a Credential Configuration not present in the offer")
	}
}

func TestPreAuthorizedGrantRejectsUnexpectedTxCode(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)

	resp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
		"tx_code":             {"unexpected"},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, resp, http.StatusBadRequest)
	payload := decodeJSONMap(t, resp)
	if got := asString(t, payload["error"]); got != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request", got)
	}
}

func TestPreAuthorizedGrantDistinguishesMissingAndWrongTxCode(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
		"tx_code_required":             true,
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	code := asString(t, offer["pre_authorized_code"])

	request := func(txCode string) map[string]interface{} {
		values := url.Values{
			"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
			"pre-authorized_code": {code},
		}
		if txCode != "" {
			values.Set("tx_code", txCode)
		}
		resp, err := http.PostForm(server.URL+"/oid4vci/token", values)
		if err != nil {
			t.Fatalf("token request failed: %v", err)
		}
		assertStatus(t, resp, http.StatusBadRequest)
		return decodeJSONMap(t, resp)
	}
	if got := asString(t, request("")["error"]); got != "invalid_request" {
		t.Fatalf("missing tx_code error = %q, want invalid_request", got)
	}
	if got := asString(t, request("wrong")["error"]); got != "invalid_grant" {
		t.Fatalf("wrong tx_code error = %q, want invalid_grant", got)
	}
}

func TestPreAuthorizedGrantExchangeIsAtomic(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	code := asString(t, offer["pre_authorized_code"])

	// Enough contenders, released together, that several are inside the
	// token handler at once. Two rarely overlap.
	const contenders = 8
	start := make(chan struct{})
	statuses := make(chan int, contenders)
	for range contenders {
		go func() {
			<-start
			resp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
				"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
				"pre-authorized_code": {code},
			})
			if err != nil {
				statuses <- 0
				return
			}
			defer resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	close(start)
	counts := map[int]int{}
	for range contenders {
		counts[<-statuses]++
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusBadRequest] != contenders-1 {
		t.Fatalf("concurrent exchange statuses = %#v, want one 200 and %d 400", counts, contenders-1)
	}
}

func TestCredentialNonceConsumptionIsAtomic(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	token := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
	nonce := fetchCNonce(t, server.URL, token)
	proof := createWalletProofJWT(t, nonce, asString(t, offer["wallet_user_id"]), testIssuerAudience)
	body, err := json.Marshal(map[string]interface{}{
		"credential_configuration_id": "UniversityDegreeCredential",
		"proofs":                      map[string]interface{}{"jwt": []string{proof}},
	})
	if err != nil {
		t.Fatalf("marshal credential request: %v", err)
	}

	statuses := make(chan int, 2)
	for range 2 {
		go func() {
			req, requestErr := http.NewRequest(http.MethodPost, server.URL+"/oid4vci/credential", bytes.NewReader(body))
			if requestErr != nil {
				statuses <- 0
				return
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			resp, requestErr := http.DefaultClient.Do(req)
			if requestErr != nil {
				statuses <- 0
				return
			}
			defer resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	counts := map[int]int{<-statuses: 1}
	counts[<-statuses]++
	if counts[http.StatusOK] != 1 || counts[http.StatusBadRequest] != 1 {
		t.Fatalf("concurrent credential statuses = %#v, want one 200 and one 400", counts)
	}
}

func TestPreAuthorizedFlowWithTxCodeAndProof(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	if got := asString(t, offerPayload["credential_issuer"]); got != testIssuerAudience {
		t.Fatalf("create-offer credential_issuer = %q, want %q", got, testIssuerAudience)
	}
	preAuthCode := asString(t, offerPayload["pre_authorized_code"])
	offerURI := asString(t, offerPayload["credential_offer_uri"])
	walletUserID := asString(t, offerPayload["wallet_user_id"])

	offerURL, err := url.Parse(offerURI)
	if err != nil {
		t.Fatalf("parse offer URI: %v", err)
	}
	offerGetResp, err := http.Get(server.URL + offerURL.Path)
	if err != nil {
		t.Fatalf("get credential offer: %v", err)
	}
	assertStatus(t, offerGetResp, http.StatusOK)
	_ = offerGetResp.Body.Close()

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	assertTokenResponseHasNoCredentialNonce(t, tokenPayload)
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusOK)
	credentialPayload := decodeJSONMap(t, credentialResp)
	if asString(t, firstCredential(t, credentialPayload)) == "" {
		t.Fatalf("expected credential in response")
	}
}

func TestCredentialIssuerMetadataWellKnown(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	resp, err := http.Get(server.URL + "/.well-known/openid-credential-issuer/oid4vci")
	if err != nil {
		t.Fatalf("metadata request failed: %v", err)
	}
	assertStatus(t, resp, http.StatusOK)
	payload := decodeJSONMap(t, resp)

	if asString(t, payload["credential_issuer"]) == "" {
		t.Fatalf("expected credential_issuer in metadata")
	}
	if asString(t, payload["credential_endpoint"]) == "" {
		t.Fatalf("expected credential_endpoint in metadata")
	}
	if asString(t, payload["nonce_endpoint"]) == "" {
		t.Fatalf("expected nonce_endpoint in metadata")
	}
	if asString(t, payload["notification_endpoint"]) == "" {
		t.Fatalf("expected notification_endpoint in metadata")
	}
	if _, stale := payload["token_endpoint"]; stale {
		t.Fatal("Final Credential Issuer Metadata must not contain draft token_endpoint")
	}
	if _, advertised := payload["batch_credential_endpoint"]; advertised {
		t.Fatal("issuer must not advertise an unsupported Batch Credential Endpoint")
	}
	batchIssuance, ok := payload["batch_credential_issuance"].(map[string]interface{})
	if !ok {
		t.Fatal("issuer must advertise batch_credential_issuance for multi-proof Credential Endpoint issuance")
	}
	batchSize, ok := batchIssuance["batch_size"].(float64)
	if !ok || int(batchSize) != batchCredentialIssuanceBatchSize {
		t.Fatalf("batch_credential_issuance.batch_size = %#v, want %d", batchIssuance["batch_size"], batchCredentialIssuanceBatchSize)
	}

	authorizationServers, ok := payload["authorization_servers"].([]interface{})
	if !ok || len(authorizationServers) != 1 {
		t.Fatalf("authorization_servers = %#v, want one issuer identifier", payload["authorization_servers"])
	}
	asResp, err := http.Get(server.URL + "/.well-known/oauth-authorization-server/oid4vci")
	if err != nil {
		t.Fatalf("authorization server metadata request failed: %v", err)
	}
	assertStatus(t, asResp, http.StatusOK)
	asMetadata := decodeJSONMap(t, asResp)
	if asString(t, asMetadata["issuer"]) != asString(t, authorizationServers[0]) {
		t.Fatalf("authorization server issuer %q does not match advertised identity %q", asString(t, asMetadata["issuer"]), asString(t, authorizationServers[0]))
	}
	if asString(t, asMetadata["jwks_uri"]) == "" {
		t.Fatal("RFC 8414 Authorization Server metadata must advertise jwks_uri")
	}
}

func TestOID4VCIJWKSMatchesAdvertisedURI(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	metadataResp, err := http.Get(server.URL + "/.well-known/oauth-authorization-server/oid4vci")
	if err != nil {
		t.Fatalf("authorization server metadata request failed: %v", err)
	}
	assertStatus(t, metadataResp, http.StatusOK)
	metadata := decodeJSONMap(t, metadataResp)
	jwksURI := asString(t, metadata["jwks_uri"])
	if !strings.HasSuffix(jwksURI, "/oid4vci/.well-known/jwks.json") {
		t.Fatalf("jwks_uri = %q, want suffix /oid4vci/.well-known/jwks.json", jwksURI)
	}

	jwksResp, err := http.Get(server.URL + "/oid4vci/.well-known/jwks.json")
	if err != nil {
		t.Fatalf("jwks request failed: %v", err)
	}
	assertStatus(t, jwksResp, http.StatusOK)
	jwks := decodeJSONMap(t, jwksResp)
	keys, ok := jwks["keys"].([]interface{})
	if !ok || len(keys) == 0 {
		t.Fatalf("jwks returned no keys: %#v", jwks)
	}

	aliasResp, err := http.Get(server.URL + "/oid4vci/jwks")
	if err != nil {
		t.Fatalf("plugin-local jwks alias request failed: %v", err)
	}
	assertStatus(t, aliasResp, http.StatusOK)
}

// TestCredentialIssuerMetadataIncludesMultiFormatConfigurations checks that
// the Credential Issuer Metadata advertises every Credential Configuration the
// issuer holds and no other, each with the parameters OID4VCI 1.0 Appendix A
// defines for its format. For the W3C formats credential_definition is
// REQUIRED: its type for all three, and its @context for ldp_vc and
// jwt_vc_json-ld (A.1.2.2, A.1.3.2). A.1.1.2 defines no @context member for
// jwt_vc_json.
func TestCredentialIssuerMetadataIncludesMultiFormatConfigurations(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	resp, err := http.Get(env.Server.URL + "/.well-known/openid-credential-issuer/oid4vci")
	if err != nil {
		t.Fatalf("metadata request failed: %v", err)
	}
	assertStatus(t, resp, http.StatusOK)
	payload := decodeJSONMap(t, resp)

	configurations, ok := payload["credential_configurations_supported"].(map[string]interface{})
	if !ok || len(configurations) == 0 {
		t.Fatalf("expected credential_configurations_supported map")
	}
	expectedFormats := map[string]string{
		"UniversityDegreeCredential":          "dc+sd-jwt",
		"UniversityDegreeCredentialSDJWT":     "dc+sd-jwt",
		"UniversityDegreeCredentialSDJWTHAIP": "dc+sd-jwt",
		"UniversityDegreeCredentialJWT":       "jwt_vc_json",
		"UniversityDegreeCredentialJWTLD":     "jwt_vc_json-ld",
		"UniversityDegreeCredentialLDP":       "ldp_vc",
		"MobileDrivingLicenceMsoMdoc":         "mso_mdoc",
		"MobileDrivingLicenceMsoMdocHAIP":     "mso_mdoc",
	}
	// The metadata and the registry the Credential Endpoint issues from name
	// the same configurations: nothing is issuable without being advertised,
	// and nothing is advertised without being issuable.
	for configurationID, registered := range env.Plugin.credentialConfigurations {
		advertised, ok := configurations[configurationID].(map[string]interface{})
		if !ok {
			t.Fatalf("configuration %q is issuable but not advertised in Credential Issuer Metadata", configurationID)
		}
		if got := asString(t, advertised["format"]); got != registered.Format {
			t.Fatalf("configuration %q advertises format %q, the issuer issues %q", configurationID, got, registered.Format)
		}
	}
	for configurationID := range configurations {
		if _, registered := env.Plugin.credentialConfigurations[configurationID]; !registered {
			t.Fatalf("configuration %q is advertised but the issuer does not hold it", configurationID)
		}
		if _, expected := expectedFormats[configurationID]; !expected {
			t.Fatalf("unexpected configuration %q in Credential Issuer Metadata", configurationID)
		}
	}
	for configurationID, expectedFormat := range expectedFormats {
		rawConfiguration, ok := configurations[configurationID]
		if !ok {
			t.Fatalf("expected configuration %q in metadata", configurationID)
		}
		configuration, ok := rawConfiguration.(map[string]interface{})
		if !ok {
			t.Fatalf("expected configuration %q to be object", configurationID)
		}
		if asString(t, configuration["format"]) != expectedFormat {
			t.Fatalf("expected configuration %q format %q, got %q", configurationID, expectedFormat, asString(t, configuration["format"]))
		}
		if _, present := configuration["claims"]; present {
			t.Fatalf("configuration %q must nest claims under credential_metadata (OID4VCI 1.0 Final)", configurationID)
		}
		switch expectedFormat {
		case credentialFormatDCSdJWT:
			if _, present := configuration["credential_definition"]; present {
				t.Fatalf("dc+sd-jwt configuration %q must use vct, not credential_definition", configurationID)
			}
			if asString(t, configuration["vct"]) == "" {
				t.Fatalf("dc+sd-jwt configuration %q missing vct", configurationID)
			}
		case credentialFormatJWTVCJSON, credentialFormatJWTVCJSONL, credentialFormatLDPVC:
			if _, present := configuration["vct"]; present {
				t.Fatalf("%s configuration %q must not carry vct, an SD-JWT VC parameter", expectedFormat, configurationID)
			}
			if _, present := configuration["doctype"]; present {
				t.Fatalf("%s configuration %q must not carry doctype, an mso_mdoc parameter", expectedFormat, configurationID)
			}
			definition, ok := configuration["credential_definition"].(map[string]interface{})
			if !ok {
				t.Fatalf("%s configuration %q credential_definition = %#v, want an object", expectedFormat, configurationID, configuration["credential_definition"])
			}
			if got, want := asString(t, definition["type"]), `["VerifiableCredential","UniversityDegreeCredential"]`; got != want {
				t.Fatalf("configuration %q credential_definition.type = %s, want %s", configurationID, got, want)
			}
			wantMembers := 2
			if expectedFormat == credentialFormatJWTVCJSON {
				wantMembers = 1
				if _, present := definition["@context"]; present {
					t.Fatalf("jwt_vc_json configuration %q credential_definition must not carry @context", configurationID)
				}
			} else {
				// The advertised @context is the @context of the credential
				// the Wallet receives. An ldp_vc carries the Data Integrity
				// context that defines its proof (Appendix A.1.2.1: "can be
				// used by the Wallet to check whether it supports a certain
				// VC or not").
				wantContext := `["https://www.w3.org/2018/credentials/v1","` + vc.UniversityDegreeContextV1 + `"]`
				if expectedFormat == credentialFormatLDPVC {
					wantContext = `["https://www.w3.org/2018/credentials/v1","` + vc.UniversityDegreeContextV1 + `","` + vc.DataIntegrityContextV2 + `"]`
				}
				if got := asString(t, definition["@context"]); got != wantContext {
					t.Fatalf("configuration %q credential_definition.@context = %s, want %s", configurationID, got, wantContext)
				}
			}
			if len(definition) != wantMembers {
				t.Fatalf("configuration %q credential_definition = %#v, want %d members", configurationID, definition, wantMembers)
			}
			signingAlgorithms, advertisesSigningAlgorithms := configuration["credential_signing_alg_values_supported"]
			if expectedFormat == credentialFormatLDPVC {
				// Appendix A.1.2.2 draws these values from the Linked Data
				// suite registry, which has no identifier for the
				// ecdsa-rdfc-2019 cryptosuite the issuer signs with, so the
				// OPTIONAL parameter is left out.
				if advertisesSigningAlgorithms {
					t.Fatalf("ldp_vc configuration %q credential_signing_alg_values_supported = %#v, want it absent", configurationID, signingAlgorithms)
				}
			} else if got := asString(t, signingAlgorithms); got != `["RS256"]` {
				t.Fatalf("configuration %q credential_signing_alg_values_supported = %s, want [\"RS256\"]", configurationID, got)
			}
			proofTypes, _ := configuration["proof_types_supported"].(map[string]interface{})
			jwtProof, _ := proofTypes["jwt"].(map[string]interface{})
			wantProofAlgorithms := `["ES256","RS256"]`
			if expectedFormat == credentialFormatLDPVC {
				wantProofAlgorithms = `["ES256"]`
			}
			if got := asString(t, jwtProof["proof_signing_alg_values_supported"]); got != wantProofAlgorithms {
				t.Fatalf("configuration %q proof_signing_alg_values_supported = %s, want %s", configurationID, got, wantProofAlgorithms)
			}
		}
	}
	for _, configurationID := range []string{"MobileDrivingLicenceMsoMdoc", "MobileDrivingLicenceMsoMdocHAIP"} {
		configuration, ok := configurations[configurationID].(map[string]interface{})
		if !ok {
			t.Fatalf("expected mdoc configuration %q to be object", configurationID)
		}
		algorithms, ok := configuration["credential_signing_alg_values_supported"].([]interface{})
		if !ok || len(algorithms) != 1 || algorithms[0] != float64(-7) {
			t.Fatalf(
				"mdoc configuration %q credential signing algorithms = %#v, want COSE algorithm -7",
				configurationID,
				configuration["credential_signing_alg_values_supported"],
			)
		}
		if _, present := configuration["claims"]; present {
			t.Fatalf("mdoc configuration %q must nest claims under credential_metadata", configurationID)
		}
		credentialMetadata, ok := configuration["credential_metadata"].(map[string]interface{})
		if !ok {
			t.Fatalf("mdoc configuration %q credential_metadata = %#v", configurationID, configuration["credential_metadata"])
		}
		claims, ok := credentialMetadata["claims"].([]interface{})
		if !ok || len(claims) == 0 {
			t.Fatalf("mdoc configuration %q credential_metadata.claims = %#v", configurationID, credentialMetadata["claims"])
		}
	}
}

func TestCredentialIssuanceSupportsMultipleFormats(t *testing.T) {
	testCases := []struct {
		name                      string
		credentialConfigurationID string
		format                    string
	}{
		{name: "sd-jwt", credentialConfigurationID: "UniversityDegreeCredential", format: "dc+sd-jwt"},
		{name: "jwt-vc-json", credentialConfigurationID: "UniversityDegreeCredentialJWT", format: "jwt_vc_json"},
		{name: "jwt-vc-json-ld", credentialConfigurationID: "UniversityDegreeCredentialJWTLD", format: "jwt_vc_json-ld"},
		{name: "ldp-vc", credentialConfigurationID: "UniversityDegreeCredentialLDP", format: "ldp_vc"},
	}
	for _, testCase := range testCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			env := newTestEnvironment(t)
			server := env.Server
			defer server.Close()

			offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
				"credential_configuration_ids": []string{testCase.credentialConfigurationID},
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
			tokenPayload := decodeJSONMap(t, tokenResp)
			accessToken := asString(t, tokenPayload["access_token"])
			cNonce := fetchCNonce(t, server.URL, accessToken)
			// The SD-JWT VC is bound to a key in JWK format, so its proof
			// carries jwk. The W3C configurations bind to a DID, so their
			// proofs name the key with a kid that is a DID URL: a did:jwk for
			// the JWT encodings and a did:key for the Data Integrity one.
			var proofJWT string
			switch testCase.format {
			case "dc+sd-jwt":
				proofJWT = createWalletProofJWTWithAlgorithm(t, cNonce, walletUserID, testIssuerAudience, "RS256")
			case "ldp_vc":
				proofJWT = createWalletDIDProofJWT(t, cNonce, testIssuerAudience, "ES256", "did:key")
			default:
				proofJWT = createWalletDIDProofJWT(t, cNonce, testIssuerAudience, "RS256", "did:jwk")
			}

			credentialResp := postJSONWithHeaders(
				t,
				server.URL+"/oid4vci/credential",
				map[string]interface{}{
					"credential_configuration_id": testCase.credentialConfigurationID,
					"proofs": map[string]interface{}{
						"jwt": []string{proofJWT},
					},
				},
				map[string]string{
					"Authorization": "Bearer " + accessToken,
				},
			)
			assertStatus(t, credentialResp, http.StatusOK)
			credentialPayload := decodeJSONMap(t, credentialResp)
			rawCredential := firstCredential(t, credentialPayload)
			credential := asString(t, rawCredential)
			if credential == "" {
				t.Fatalf("expected credential in response")
			}
			if testCase.format == "dc+sd-jwt" {
				// RFC 9901 Sections 4.1 and 4.1.1 require the no-KB compact
				// form to end in "~" and _sd_alg to occur only at payload
				// top level. SD-JWT VC Section 2.2.1 requires typ dc+sd-jwt.
				if !strings.HasSuffix(credential, "~") {
					t.Fatalf("issued sd-jwt compact serialization missing trailing tilde: %q", credential)
				}
				envelope, err := vc.ParseSDJWTEnvelope(credential)
				if err != nil {
					t.Fatalf("ParseSDJWTEnvelope: %v", err)
				}
				if envelope.HasKeyBindingJWT() {
					t.Fatal("issuer returned an SD-JWT+KB to the holder")
				}
				decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
				if err != nil {
					t.Fatalf("decode issuer-signed jwt: %v", err)
				}
				if got := asString(t, decoded.Header["typ"]); got != "dc+sd-jwt" {
					t.Fatalf("issuer typ = %q, want dc+sd-jwt", got)
				}
				if got := asString(t, decoded.Payload["_sd_alg"]); got != "sha-256" {
					t.Fatalf("top-level _sd_alg = %q, want sha-256", got)
				}
				if _, legacy := decoded.Payload["vc"]; legacy {
					t.Fatal("dc+sd-jwt payload must not use the legacy vc claim")
				}
				if _, ok := decoded.Payload["_sd"].([]interface{}); !ok {
					t.Fatalf("top-level _sd = %#v, want disclosure digest array", decoded.Payload["_sd"])
				}
				cnf, _ := decoded.Payload["cnf"].(map[string]interface{})
				if _, unexpected := cnf["jkt"]; unexpected {
					t.Fatal("dc+sd-jwt cnf must carry jwk without the redundant jkt extension")
				}
				if _, _, err := vc.ProcessSDJWTDisclosures(
					map[string]interface{}(decoded.Payload),
					envelope.Disclosures,
				); err != nil {
					t.Fatalf("issued sd-jwt disclosures do not process: %v", err)
				}
				return
			}

			wantContext := `["https://www.w3.org/2018/credentials/v1","` + vc.UniversityDegreeContextV1 + `"]`
			wantType := `["VerifiableCredential","UniversityDegreeCredential"]`
			if testCase.format == "ldp_vc" {
				// OID4VCI 1.0 Appendix A.1.2: an ldp_vc credential is a JSON
				// object, secured with a Data Integrity proof. It is a VC
				// Data Model 1.1 credential, so it carries issuanceDate and
				// expirationDate and no 2.0 validFrom or validUntil.
				credentialObject, isObject := rawCredential.(map[string]interface{})
				if !isObject {
					t.Fatalf("ldp_vc credential is %T, want a JSON object", rawCredential)
				}
				for _, member := range []string{"id", "validFrom", "validUntil"} {
					if _, present := credentialObject[member]; present {
						t.Fatalf("ldp_vc credential carries %s", member)
					}
				}
				for _, member := range []string{"issuanceDate", "expirationDate", "proof"} {
					if _, present := credentialObject[member]; !present {
						t.Fatalf("ldp_vc credential is missing %s", member)
					}
				}
				// The Data Integrity context follows the credential's own: it
				// defines the proof, which the 2018 credentials context
				// does not. It is the @context the configuration advertises.
				wantSecuredContext := strings.TrimSuffix(wantContext, "]") + `,"` + vc.DataIntegrityContextV2 + `"]`
				if got := asString(t, credentialObject["@context"]); got != wantSecuredContext {
					t.Fatalf("ldp_vc @context = %s, want %s", got, wantSecuredContext)
				}
				if got := asString(t, credentialObject["type"]); got != wantType {
					t.Fatalf("ldp_vc type = %s, want %s", got, wantType)
				}
				credentialSubject, _ := credentialObject["credentialSubject"].(map[string]interface{})
				assertHolderIsProofKeyDID(t, asString(t, credentialSubject["id"]), proofJWT, "did:key:")
				return
			}

			// jwt_vc_json and jwt_vc_json-ld: a VC Data Model 1.1 credential
			// in the JWT encoding. Section 6.3.1: "typ, if present, MUST be
			// set to JWT.", "iss MUST represent the issuer property", "sub
			// MUST represent the id property contained in the
			// credentialSubject", "nbf MUST represent issuanceDate" and "exp
			// MUST represent the expirationDate property".
			if _, isString := rawCredential.(string); !isString {
				t.Fatalf("%s credential is %T, want a JWT string", testCase.format, rawCredential)
			}
			parsed, err := jwt.Parse(credential, func(token *jwt.Token) (interface{}, error) {
				if token.Method.Alg() != "RS256" {
					return nil, fmt.Errorf("credential alg is %q, the configuration advertises RS256", token.Method.Alg())
				}
				return env.Plugin.keySet.RSAPublicKey(), nil
			})
			if err != nil || !parsed.Valid {
				t.Fatalf("issued %s credential does not verify under the issuer key: %v", testCase.format, err)
			}
			if got := asString(t, parsed.Header["typ"]); got != "JWT" {
				t.Fatalf("credential typ = %q, want JWT", got)
			}
			if got := asString(t, parsed.Header["kid"]); got != env.Plugin.keySet.RSAKeyID() {
				t.Fatalf("credential kid = %q, want the issuer key id %q", got, env.Plugin.keySet.RSAKeyID())
			}
			claims, _ := parsed.Claims.(jwt.MapClaims)
			// The credential has no id, so there is no jti, and vct is an
			// SD-JWT VC claim. The key binding is credentialSubject.id, so
			// there is no cnf.
			if len(claims) != 5 {
				t.Fatalf("credential claims = %v, want exactly iss, sub, nbf, exp and vc", claims)
			}
			for _, claim := range []string{"iss", "sub", "nbf", "exp", "vc"} {
				if _, present := claims[claim]; !present {
					t.Fatalf("credential is missing the %s claim", claim)
				}
			}
			notBefore, _ := claims["nbf"].(float64)
			expires, _ := claims["exp"].(float64)
			if notBefore <= 0 || expires <= notBefore {
				t.Fatalf("credential nbf = %v and exp = %v, want exp after nbf", claims["nbf"], claims["exp"])
			}
			vcClaim, _ := claims["vc"].(map[string]interface{})
			if len(vcClaim) != 3 {
				t.Fatalf("vc claim = %v, want exactly @context, type and credentialSubject", vcClaim)
			}
			if got := asString(t, vcClaim["@context"]); got != wantContext {
				t.Fatalf("vc @context = %s, want %s", got, wantContext)
			}
			if got := asString(t, vcClaim["type"]); got != wantType {
				t.Fatalf("vc type = %s, want %s", got, wantType)
			}
			credentialSubject, _ := vcClaim["credentialSubject"].(map[string]interface{})
			subject := asString(t, claims["sub"])
			if got := asString(t, credentialSubject["id"]); got != subject {
				t.Fatalf("credentialSubject.id = %q, sub = %q: they must name the same holder", got, subject)
			}
			assertHolderIsProofKeyDID(t, subject, proofJWT, "did:jwk:")
		})
	}
}

// assertHolderIsProofKeyDID asserts that a credential is bound to the DID of
// the DID URL its proof named the key with. OID4VCI 1.0 Appendix F.1: "the
// kid refers to a DID URL which identifies a particular key in the DID
// Document that the Credential is to be bound to."
func assertHolderIsProofKeyDID(t *testing.T, did string, proofJWT string, wantMethodPrefix string) {
	t.Helper()
	if !strings.HasPrefix(did, wantMethodPrefix) {
		t.Fatalf("holder %q is not a %s DID", did, wantMethodPrefix)
	}
	proof, err := crypto.DecodeTokenWithoutValidation(proofJWT)
	if err != nil {
		t.Fatalf("decode proof jwt: %v", err)
	}
	if _, embedsKey := proof.Header["jwk"]; embedsKey {
		t.Fatal("a proof for a DID-bound configuration must not carry jwk")
	}
	kid, _ := proof.Header["kid"].(string)
	if proofDID, _, _ := strings.Cut(kid, "#"); proofDID != did {
		t.Fatalf("holder = %q, the proof named its key with %q", did, kid)
	}
}

func TestUniversityDegreeCredentialAcceptsES256Proof(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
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
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletProofJWTWithAlgorithm(t, cNonce, walletUserID, testIssuerAudience, "ES256")

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusOK)
}

func TestCredentialIssuanceIgnoresRemovedFormatParameter(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredentialLDP"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletDIDProofJWT(t, cNonce, testIssuerAudience, "ES256", "did:jwk")

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredentialLDP",
			"format":                      "jwt_vc_json",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusOK)
}

// TestLDPCredentialProofCoversEveryClaim issues an ldp_vc and checks VC Data
// Integrity 1.0 Section 2.4.3 on it: every member is defined by an approved
// context, so a change to any claim after issuance breaks the proof. The
// context that defines the credential's own terms is served by the issuer.
func TestLDPCredentialProofCoversEveryClaim(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	server := env.Server

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredentialLDP"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletDIDProofJWT(t, cNonce, testIssuerAudience, "ES256", "did:jwk")

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredentialLDP",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusOK)
	issued, ok := decodeJSONMap(t, credentialResp)["credentials"].([]interface{})
	if !ok || len(issued) != 1 {
		t.Fatalf("expected one issued credential, got %#v", issued)
	}
	serialized, err := json.Marshal(issued[0].(map[string]interface{})["credential"])
	if err != nil {
		t.Fatalf("marshal issued credential: %v", err)
	}
	parse := func() map[string]interface{} {
		var credential map[string]interface{}
		if err := json.Unmarshal(serialized, &credential); err != nil {
			var encoded string
			if err := json.Unmarshal(serialized, &encoded); err != nil {
				t.Fatalf("issued credential is neither an object nor a string: %v", err)
			}
			if err := json.Unmarshal([]byte(encoded), &credential); err != nil {
				t.Fatalf("parse issued credential: %v", err)
			}
		}
		return credential
	}

	issuerJWK, found := env.Plugin.keySet.GetJWKByID(env.Plugin.keySet.ECKeyID())
	if !found {
		t.Fatalf("issuer ec jwk is unavailable")
	}
	issuerKeys := []crypto.JWK{issuerJWK}
	credential := parse()
	if err := vc.VerifyDataIntegrityDocument(credential, issuerKeys); err != nil {
		t.Fatalf("issued ldp_vc does not verify under the issuer key: %v", err)
	}
	for _, context := range credential["@context"].([]interface{}) {
		if _, approved := vc.ApprovedJSONLDContext(asString(t, context)); !approved {
			t.Fatalf("issued ldp_vc names context %v, which has no approved local copy", context)
		}
	}
	for _, member := range []string{"credentialStatus", "vct"} {
		if _, present := credential[member]; present {
			t.Fatalf("issued ldp_vc carries %s", member)
		}
	}

	subject := credential["credentialSubject"].(map[string]interface{})
	if len(subject) < 3 {
		t.Fatalf("expected subject claims in the issued ldp_vc, got %v", subject)
	}
	for claim := range subject {
		if claim == "id" {
			continue
		}
		altered := parse()
		altered["credentialSubject"].(map[string]interface{})[claim] = "altered"
		if err := vc.VerifyDataIntegrityDocument(altered, issuerKeys); err == nil {
			t.Fatalf("the ldp_vc still verifies after its %s claim was changed", claim)
		}
	}
	altered := parse()
	altered["issuer"].(map[string]interface{})["name"] = "Another Issuer"
	if err := vc.VerifyDataIntegrityDocument(altered, issuerKeys); err == nil {
		t.Fatalf("the ldp_vc still verifies after its issuer name was changed")
	}

	contextResp, err := http.Get(server.URL + "/oid4vci/contexts/university-degree/v1")
	if err != nil {
		t.Fatalf("context request failed: %v", err)
	}
	defer contextResp.Body.Close()
	if contextResp.StatusCode != http.StatusOK || contextResp.Header.Get("Content-Type") != "application/ld+json" {
		t.Fatalf("context response: status %d, content type %q", contextResp.StatusCode, contextResp.Header.Get("Content-Type"))
	}
	served, err := io.ReadAll(contextResp.Body)
	if err != nil {
		t.Fatalf("read context response: %v", err)
	}
	local, _ := vc.ApprovedJSONLDContext(vc.UniversityDegreeContextV1)
	if !bytes.Equal(served, local) {
		t.Fatalf("the served context differs from the local copy the proof was made with")
	}
}

// OpenID4VCI 1.0 Section 12.2.2: "Credential Issuers publishing metadata MUST
// make a JSON document available at the path formed by inserting the string
// /.well-known/openid-credential-issuer into the Credential Issuer Identifier
// between the host component and the path component, if any." The identifier
// has the path /oid4vci, so that is one path of the origin and none under the
// mount.
func TestCredentialIssuerMetadataIsServedOnlyAtThePathOfItsIdentifier(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	for path, want := range map[string]int{
		"/.well-known/openid-credential-issuer/oid4vci":            http.StatusOK,
		"/.well-known/openid-credential-issuer/oid4vci/":           http.StatusNotFound,
		"/.well-known/openid-credential-issuer/oid4vci/unexpected": http.StatusNotFound,
		"/.well-known/openid-credential-issuer":                    http.StatusNotFound,
		"/oid4vci/.well-known/openid-credential-issuer":            http.StatusNotFound,
		"/oid4vci/.well-known/openid-credential-issuer/unexpected": http.StatusNotFound,
	} {
		resp, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatalf("metadata request failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestDeferredIssuanceFlow(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized/deferred", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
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
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusAccepted)
	credentialPayload := decodeJSONMap(t, credentialResp)
	transactionID := asString(t, credentialPayload["transaction_id"])
	if transactionID == "" {
		t.Fatalf("expected deferred transaction_id")
	}
	if _, found := credentialPayload["notification_id"]; found {
		t.Fatal("notification_id must not be returned before credentials are present")
	}

	time.Sleep(deferredReadyDelay + 200*time.Millisecond)

	type pollResult struct {
		Status  int
		Payload map[string]interface{}
		Err     error
	}
	results := make(chan pollResult, 2)
	var pollers sync.WaitGroup
	for range 2 {
		pollers.Add(1)
		go func() {
			defer pollers.Done()
			body, marshalErr := json.Marshal(map[string]string{"transaction_id": transactionID})
			if marshalErr != nil {
				results <- pollResult{Err: marshalErr}
				return
			}
			req, requestErr := http.NewRequest(http.MethodPost, server.URL+"/oid4vci/deferred_credential", bytes.NewReader(body))
			if requestErr != nil {
				results <- pollResult{Err: requestErr}
				return
			}
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Content-Type", "application/json")
			resp, requestErr := http.DefaultClient.Do(req)
			if requestErr != nil {
				results <- pollResult{Err: requestErr}
				return
			}
			defer resp.Body.Close()
			payload := make(map[string]interface{})
			decodeErr := json.NewDecoder(resp.Body).Decode(&payload)
			results <- pollResult{Status: resp.StatusCode, Payload: payload, Err: decodeErr}
		}()
	}
	pollers.Wait()
	close(results)

	successes := 0
	rejections := 0
	for result := range results {
		if result.Err != nil {
			t.Fatalf("deferred poll failed: %v", result.Err)
		}
		switch result.Status {
		case http.StatusOK:
			successes++
			if asString(t, firstCredential(t, result.Payload)) == "" {
				t.Fatal("expected deferred credential")
			}
			if asString(t, result.Payload["notification_id"]) == "" {
				t.Fatal("expected notification_id only after deferred credential issuance completed")
			}
		case http.StatusBadRequest:
			rejections++
			if asString(t, result.Payload["error"]) != "invalid_transaction_id" {
				t.Fatalf("concurrent loser error = %v, want invalid_transaction_id", result.Payload["error"])
			}
		default:
			t.Fatalf("unexpected concurrent deferred status %d", result.Status)
		}
	}
	if successes != 1 || rejections != 1 {
		t.Fatalf("concurrent deferred results: successes=%d rejections=%d, want 1 each", successes, rejections)
	}
}

func TestDeferredCredentialAcceptsEncryptedRequestMediaType(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized/deferred", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])

	req, err := http.NewRequest(http.MethodPost, server.URL+"/oid4vci/deferred_credential", strings.NewReader("not-a-jwe"))
	if err != nil {
		t.Fatalf("build deferred request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/jwt")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("deferred request failed: %v", err)
	}
	assertStatus(t, resp, http.StatusBadRequest)
	payload := decodeJSONMap(t, resp)
	description := asString(t, payload["error_description"])
	if strings.Contains(description, "Content-Type must be application/json") {
		t.Fatalf("deferred endpoint still rejects application/jwt: %q", description)
	}
	if !strings.Contains(description, "encrypted deferred credential request is invalid") {
		t.Fatalf("error_description = %q, want encrypted deferred credential request is invalid", description)
	}
}

func TestDeferredIssuancePendingReturnsRetryHints(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized/deferred", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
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
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofJWT := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusAccepted)
	credentialPayload := decodeJSONMap(t, credentialResp)
	transactionID := asString(t, credentialPayload["transaction_id"])
	if transactionID == "" {
		t.Fatalf("expected deferred transaction_id")
	}
	initialRetry, ok := credentialPayload["interval"].(float64)
	if !ok || int(initialRetry) < 1 {
		t.Fatalf("expected interval >= 1, got %v", credentialPayload["interval"])
	}

	pendingResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/deferred_credential",
		map[string]interface{}{
			"transaction_id": transactionID,
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, pendingResp, http.StatusAccepted)
	retryAfterHeader := strings.TrimSpace(pendingResp.Header.Get("Retry-After"))
	if retryAfterHeader == "" {
		t.Fatalf("expected Retry-After header on pending deferred response")
	}
	pendingPayload := decodeJSONMap(t, pendingResp)
	if asString(t, pendingPayload["transaction_id"]) != transactionID {
		t.Fatalf("expected transaction_id %q, got %v", transactionID, pendingPayload["transaction_id"])
	}
	pendingRetry, ok := pendingPayload["interval"].(float64)
	if !ok || int(pendingRetry) < 1 {
		t.Fatalf("expected interval >= 1, got %v", pendingPayload["interval"])
	}
}

func TestCredentialRequestRejectsNonceMismatchProof(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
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
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	_ = fetchCNonce(t, server.URL, accessToken)

	proofJWT := createWalletProofJWT(t, "wrong-nonce", walletUserID, testIssuerAudience)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	credentialPayload := decodeJSONMap(t, credentialResp)
	if asString(t, credentialPayload["error"]) != "invalid_nonce" {
		t.Fatalf("expected invalid_nonce error, got %v", credentialPayload["error"])
	}
}

func TestCredentialRequestRejectsReplayOfPreviousProof(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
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
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	cNonce := fetchCNonce(t, server.URL, accessToken)

	proofJWT := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)

	firstCredentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, firstCredentialResp, http.StatusOK)
	_ = firstCredentialResp.Body.Close()

	replayCredentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, replayCredentialResp, http.StatusBadRequest)
	replayPayload := decodeJSONMap(t, replayCredentialResp)
	if asString(t, replayPayload["error"]) != "invalid_nonce" {
		t.Fatalf("expected invalid_nonce on replay, got %v", replayPayload["error"])
	}
}

func TestCredentialRequestRejectsMissingProof(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, payload["error"]) != "invalid_proof" {
		t.Fatalf("expected invalid_proof error, got %v", payload["error"])
	}
}

func TestCredentialRequestRejectsArrayProofsShape(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": []map[string]interface{}{
				{"proof_type": "jwt", "jwt": "not-a-proof"},
			},
		},
		map[string]string{"Authorization": "Bearer " + asString(t, tokenPayload["access_token"])},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, payload["error"]) != "invalid_proof" {
		t.Fatalf("expected invalid_proof for array-shaped proofs, got %v", payload["error"])
	}
}

func TestCredentialRequestIgnoresUnknownSingularProofWhenProofsPresent(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])
	proofJWT := createWalletProofJWT(
		t,
		fetchCNonce(t, server.URL, accessToken),
		asString(t, offerPayload["wallet_user_id"]),
		testIssuerAudience,
	)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proof": map[string]interface{}{
				"proof_type": "jwt",
				"jwt":        "invalid-singular-proof",
			},
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, credentialResp, http.StatusOK)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, firstCredential(t, payload)) == "" {
		t.Fatal("expected standard proofs to be processed while unknown proof is ignored")
	}
}

func TestCredentialRequestIgnoresUnknownSingularProofWithoutProofs(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proof": map[string]interface{}{
				"proof_type": "jwt",
				"jwt":        "ignored-legacy-value",
			},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, payload["error"]) != "invalid_proof" {
		t.Fatalf("expected invalid_proof because standard proofs is absent, got %v", payload["error"])
	}
}

func TestCredentialRequestRejectsProofSignedByDifferentWallet(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	aliceOfferResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"wallet_user_id":               "alice",
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, aliceOfferResp, http.StatusCreated)
	aliceOffer := decodeJSONMap(t, aliceOfferResp)

	bobOfferResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"wallet_user_id":               "bob",
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, bobOfferResp, http.StatusCreated)
	bobOffer := decodeJSONMap(t, bobOfferResp)

	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, aliceOffer["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])

	// A proof that names Bob's wallet as iss cannot ride on Alice's token. The
	// token came from anonymous Pre-Authorized Code access, so OID4VCI 1.0
	// Appendix F.1 requires the proof to omit iss altogether.
	proofJWT := createWalletProofJWTWithIss(
		t,
		fetchCNonce(t, server.URL, accessToken),
		testIssuerAudience,
		asString(t, bobOffer["wallet_user_id"]),
	)

	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, payload["error"]) != "invalid_proof" {
		t.Fatalf("expected invalid_proof error, got %v", payload["error"])
	}
}

func TestAuthorizationDetailsIssuesTokenBoundCredentialIdentifiers(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	accessToken, walletUserID, credentialIdentifier, tokenPayload := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		env.Server.URL,
		[]string{"UniversityDegreeCredential", "UniversityDegreeCredentialJWT"},
		[]string{"UniversityDegreeCredential"},
	)
	details, ok := tokenPayload["authorization_details"].([]interface{})
	if !ok || len(details) != 1 {
		t.Fatalf("expected one authorization_details response item, got %v", tokenPayload["authorization_details"])
	}
	cNonce := fetchCNonce(t, env.Server.URL, accessToken)
	proofJWT := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)
	credentialResp := postJSONWithHeaders(
		t,
		env.Server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": credentialIdentifier,
			"proofs":                map[string]interface{}{"jwt": []string{proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, credentialResp, http.StatusOK)
	payload := decodeJSONMap(t, credentialResp)
	if asString(t, firstCredential(t, payload)) == "" {
		t.Fatal("expected credential issued through credential_identifier")
	}
	if asString(t, payload["notification_id"]) == "" {
		t.Fatal("expected access-grant-bound notification_id")
	}
	if _, legacy := payload["credential"]; legacy {
		t.Fatal("Final Credential Response must not use singular credential")
	}
}

func TestCredentialRejectsUnknownConfigurationBeforeIdentifierRequirement(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, walletUserID, _, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	proofJWT := createWalletProofJWT(t, fetchCNonce(t, server.URL, accessToken), walletUserID, testIssuerAudience)
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "DoesNotExistInIssuerMetadata",
			"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusBadRequest)
	payload := decodeJSONMap(t, resp)
	if asString(t, payload["error"]) != "unknown_credential_configuration" {
		t.Fatalf("error = %q, want unknown_credential_configuration (OID4VCI precedence over missing credential_identifier)", payload["error"])
	}
}

func TestCredentialRejectsUnknownConfigurationWithoutAuthorizationDetails(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSONWithHeaders(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	}, nil)
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	preAuthorizedCode := asString(t, offer["pre_authorized_code"])
	walletUserID := asString(t, offer["wallet_user_id"])
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthorizedCode},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
	proofJWT := createWalletProofJWT(t, fetchCNonce(t, server.URL, accessToken), walletUserID, testIssuerAudience)
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "DoesNotExistInIssuerMetadata",
			"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusBadRequest)
	if asString(t, decodeJSONMap(t, resp)["error"]) != "unknown_credential_configuration" {
		t.Fatalf("expected unknown_credential_configuration")
	}
}

func TestCredentialIdentifierRejectsMixedUnknownAndCrossTokenValues(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()

	tokenA, subjectA, identifierA, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t, env.Server.URL, []string{"UniversityDegreeCredential"}, []string{"UniversityDegreeCredential"},
	)
	_, _, identifierB, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t, env.Server.URL, []string{"UniversityDegreeCredential"}, []string{"UniversityDegreeCredential"},
	)
	proofJWT := createWalletProofJWT(t, fetchCNonce(t, env.Server.URL, tokenA), subjectA, testIssuerAudience)
	tests := []struct {
		name    string
		payload map[string]interface{}
		error   string
	}{
		{
			name: "mixed identifiers",
			payload: map[string]interface{}{
				"credential_identifier":       identifierA,
				"credential_configuration_id": "UniversityDegreeCredential",
				"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
			},
			error: "invalid_credential_request",
		},
		{
			name: "unknown identifier",
			payload: map[string]interface{}{
				"credential_identifier": "unknown-credential-dataset",
				"proofs":                map[string]interface{}{"jwt": []string{proofJWT}},
			},
			error: "unknown_credential_identifier",
		},
		{
			name: "identifier from another token",
			payload: map[string]interface{}{
				"credential_identifier": identifierB,
				"proofs":                map[string]interface{}{"jwt": []string{proofJWT}},
			},
			error: "unknown_credential_identifier",
		},
		{
			name: "configuration id after identifiers returned",
			payload: map[string]interface{}{
				"credential_configuration_id": "UniversityDegreeCredential",
				"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
			},
			error: "invalid_credential_request",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			resp := postJSONWithHeaders(
				t,
				env.Server.URL+"/oid4vci/credential",
				testCase.payload,
				map[string]string{"Authorization": "Bearer " + tokenA},
			)
			assertStatus(t, resp, http.StatusBadRequest)
			payload := decodeJSONMap(t, resp)
			if asString(t, payload["error"]) != testCase.error {
				t.Fatalf("expected %s, got %v", testCase.error, payload["error"])
			}
		})
	}
}

func TestCredentialIdentifierUnknownWithoutTokenAuthorizationDetails(t *testing.T) {
	// OID4VCI §8.3.1.2 unknown_credential_identifier: an unbound
	// credential_identifier yields unknown_credential_identifier even when the
	// Token Response never returned credential_identifiers.
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	offer := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := decodeJSONMap(t, tokenResp)
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{"credential_identifier": "unknown:" + t.Name()},
		map[string]string{"Authorization": "Bearer " + asString(t, token["access_token"])},
	)
	assertStatus(t, resp, http.StatusBadRequest)
	payload := decodeJSONMap(t, resp)
	if asString(t, payload["error"]) != "unknown_credential_identifier" {
		t.Fatalf("expected unknown_credential_identifier, got %v", payload["error"])
	}
}

func TestAuthorizationCodeGrantReturnsCredentialIdentifiers(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	clientID := "oid4vci-authorization-details-client"
	redirectURI := "https://wallet.example/callback"
	env.IDP.RegisterClient(&models.Client{
		ID:           clientID,
		Public:       true,
		RedirectURIs: []string{redirectURI},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"vc:university_degree"},
	})
	authCode, err := env.IDP.CreateAuthorizationCode(
		clientID, "alice", redirectURI, "vc:university_degree", "", "", "", "", "", time.Now(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.IDP.BindCredentialAuthorizationDetails(authCode.Code, []string{"UniversityDegreeCredential"}); err != nil {
		t.Fatal(err)
	}
	tokenResp, err := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {authCode.Code},
		"client_id":    {clientID},
		"redirect_uri": {redirectURI},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	credentialIdentifier := credentialIdentifierFromTokenResponse(t, tokenPayload)
	accessToken := asString(t, tokenPayload["access_token"])
	env.Plugin.mu.RLock()
	grant := env.Plugin.accessGrants[accessToken]
	env.Plugin.mu.RUnlock()
	if grant == nil || grant.CredentialIdentifiers[credentialIdentifier] != "UniversityDegreeCredential" {
		t.Fatal("authorization-code credential_identifier was not bound to the real access grant")
	}

	replayResp, err := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {authCode.Code},
		"client_id":    {clientID},
		"redirect_uri": {redirectURI},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, replayResp, http.StatusBadRequest)
	_ = decodeJSONMap(t, replayResp)
	if !env.IDP.IsTokenRevoked(accessToken) {
		t.Fatal("authorization-code replay did not revoke the previously issued OID4VCI access token")
	}

	// FAPI2 attempt-reuse-authorization-code: the resource endpoint MUST reject
	// the revoked access token with HTTP 4xx (RFC 6749 §4.1.2 SHOULD + RFC 6750).
	resourceResp := postJSONWithHeaders(
		t,
		env.Server.URL+"/oid4vci/credential",
		map[string]interface{}{"credential_identifier": credentialIdentifier},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	if resourceResp.StatusCode < 400 || resourceResp.StatusCode > 499 {
		t.Fatalf("credential endpoint status = %d after code replay, want 4xx", resourceResp.StatusCode)
	}
	resourcePayload := decodeJSONMap(t, resourceResp)
	if asString(t, resourcePayload["error"]) != "invalid_token" {
		t.Fatalf("credential endpoint error = %v, want invalid_token", resourcePayload["error"])
	}
}

func TestTokenAuthorizationDetailsRejectsMissingIssuerLocation(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	offer := decodeJSONMap(t, offerResp)
	rawDetails, err := json.Marshal([]map[string]interface{}{{
		"type":                        "openid_credential",
		"credential_configuration_id": "UniversityDegreeCredential",
	}})
	if err != nil {
		t.Fatal(err)
	}
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code":   {asString(t, offer["pre_authorized_code"])},
		"authorization_details": {string(rawDetails)},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusBadRequest)
	payload := decodeJSONMap(t, tokenResp)
	if asString(t, payload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request, got %v", payload["error"])
	}
}

func TestNotificationEndpointMutatesStateAndIsIdempotent(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	accessToken, notificationID := issueCredentialForNotification(t, env)
	session, _, err := env.LookingGlass.CreateSession("oid4vci", "notification")
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{
		"Authorization":           "Bearer " + accessToken,
		"X-Looking-Glass-Session": session.ID,
	}
	payload := map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_accepted",
	}
	for attempt := 0; attempt < 2; attempt++ {
		resp := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/notification", payload, headers)
		assertStatus(t, resp, http.StatusNoContent)
		_ = resp.Body.Close()
	}
	env.Plugin.mu.RLock()
	record := env.Plugin.notifications[notificationID]
	eventCount := len(record.Events)
	env.Plugin.mu.RUnlock()
	if eventCount != 1 {
		t.Fatalf("idempotent retry mutated state %d times, want 1", eventCount)
	}
	storedSession, ok := env.LookingGlass.GetSession(session.ID)
	if !ok || len(storedSession.Events) != 2 {
		t.Fatalf("expected Looking Glass events for initial notification and retry, got %#v", storedSession)
	}
	if retry, _ := storedSession.Events[1].Data["idempotent_retry"].(bool); !retry {
		t.Fatal("expected retry Looking Glass event to identify idempotent processing")
	}
}

func TestNotificationEndpointRejectsInvalidRequestsAndCrossTokenID(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	accessToken, notificationID := issueCredentialForNotification(t, env)
	otherToken, _, _, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t, env.Server.URL, []string{"UniversityDegreeCredential"}, []string{"UniversityDegreeCredential"},
	)
	tests := []struct {
		name    string
		token   string
		payload map[string]interface{}
		status  int
		error   string
	}{
		{
			name:    "unknown event",
			token:   accessToken,
			payload: map[string]interface{}{"notification_id": notificationID, "event": "Credential_Accepted"},
			status:  http.StatusBadRequest, error: "invalid_notification_request",
		},
		{
			name:    "invalid description characters",
			token:   accessToken,
			payload: map[string]interface{}{"notification_id": notificationID, "event": "credential_failure", "event_description": "bad\nvalue"},
			status:  http.StatusBadRequest, error: "invalid_notification_request",
		},
		{
			name:    "unknown notification id",
			token:   accessToken,
			payload: map[string]interface{}{"notification_id": "unknown", "event": "credential_deleted"},
			status:  http.StatusBadRequest, error: "invalid_notification_id",
		},
		{
			name:    "cross token notification id",
			token:   otherToken,
			payload: map[string]interface{}{"notification_id": notificationID, "event": "credential_accepted"},
			status:  http.StatusBadRequest, error: "invalid_notification_id",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			resp := postJSONWithHeaders(
				t,
				env.Server.URL+"/oid4vci/notification",
				testCase.payload,
				map[string]string{"Authorization": "Bearer " + testCase.token},
			)
			assertStatus(t, resp, testCase.status)
			payload := decodeJSONMap(t, resp)
			if asString(t, payload["error"]) != testCase.error {
				t.Fatalf("expected %s, got %v", testCase.error, payload["error"])
			}
		})
	}

	unauthorized := postJSON(t, env.Server.URL+"/oid4vci/notification", map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_accepted",
	})
	assertStatus(t, unauthorized, http.StatusUnauthorized)
	_ = decodeJSONMap(t, unauthorized)
}

func TestDecodeNotificationRequestRejectsDuplicatesAndIgnoresUnknownParameters(t *testing.T) {
	if _, err := decodeNotificationRequest(strings.NewReader(
		`{"notification_id":"one","notification_id":"two","event":"credential_accepted"}`,
	)); err == nil {
		t.Fatal("expected repeated notification_id to be rejected")
	}
	req, err := decodeNotificationRequest(strings.NewReader(
		`{"notification_id":"one","event":"credential_accepted","extension":{"value":true}}`,
	))
	if err != nil {
		t.Fatalf("unknown notification parameter must be ignored: %v", err)
	}
	if req.NotificationID != "one" || req.Event != "credential_accepted" {
		t.Fatalf("decoded notification request = %#v", req)
	}
}

func TestCredentialAndTokenEndpointsRequireExactMediaTypes(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	tokenReq, err := http.NewRequest(
		http.MethodPost,
		server.URL+"/oid4vci/token",
		strings.NewReader("grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code"),
	)
	if err != nil {
		t.Fatal(err)
	}
	tokenResp, err := http.DefaultClient.Do(tokenReq)
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusBadRequest)
	if errorCode := asString(t, decodeJSONMap(t, tokenResp)["error"]); errorCode != "invalid_request" {
		t.Fatalf("token media-type error = %q, want invalid_request", errorCode)
	}

	accessToken, _, _, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	credentialReq, err := http.NewRequest(
		http.MethodPost,
		server.URL+"/oid4vci/credential",
		strings.NewReader(`{"credential_identifier":"unused"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	credentialReq.Header.Set("Authorization", "Bearer "+accessToken)
	credentialReq.Header.Set("Content-Type", "application/json-patch+json")
	credentialResp, err := http.DefaultClient.Do(credentialReq)
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, credentialResp, http.StatusBadRequest)
	if errorCode := asString(t, decodeJSONMap(t, credentialResp)["error"]); errorCode != "invalid_credential_request" {
		t.Fatalf("credential media-type error = %q, want invalid_credential_request", errorCode)
	}
}

func TestCredentialMalformedJSONUsesCredentialErrorCode(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, _, _, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)

	for name, body := range map[string]string{
		"malformed JSON":        "{",
		"repeated parameter":    `{"credential_identifier":"one","credential_identifier":"two"}`,
		"non-object JSON value": `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, server.URL+"/oid4vci/credential", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, resp, http.StatusBadRequest)
			if errorCode := asString(t, decodeJSONMap(t, resp)["error"]); errorCode != "invalid_credential_request" {
				t.Fatalf("malformed credential request error = %q, want invalid_credential_request", errorCode)
			}
		})
	}
}

func TestCredentialIssuesBatchBoundToDistinctProofKeys(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, walletUserID, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofA := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)
	proofB := createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience)
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": identifier,
			"proofs":                map[string]interface{}{"jwt": []string{proofA, proofB}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusOK)
	payload := decodeJSONMap(t, resp)
	credentials, ok := payload["credentials"].([]interface{})
	if !ok || len(credentials) != 2 {
		t.Fatalf("credentials = %#v, want 2 issued credentials", payload["credentials"])
	}

	thumbprints := make(map[string]struct{}, 2)
	subjects := make(map[string]struct{}, 2)
	vcts := make(map[string]struct{}, 2)
	for _, entry := range credentials {
		entryMap, ok := entry.(map[string]interface{})
		if !ok {
			t.Fatalf("credential entry = %#v", entry)
		}
		compact := asString(t, entryMap["credential"])
		envelope, err := vc.ParseSDJWTEnvelope(compact)
		if err != nil {
			t.Fatalf("ParseSDJWTEnvelope: %v", err)
		}
		decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
		if err != nil {
			t.Fatalf("decode issuer-signed jwt: %v", err)
		}
		subjects[asString(t, decoded.Payload["sub"])] = struct{}{}
		vcts[asString(t, decoded.Payload["vct"])] = struct{}{}
		cnf, _ := decoded.Payload["cnf"].(map[string]interface{})
		jwkRaw, ok := cnf["jwk"]
		if !ok {
			t.Fatal("batch credential missing cnf.jwk binding")
		}
		raw, err := json.Marshal(jwkRaw)
		if err != nil {
			t.Fatalf("marshal cnf.jwk: %v", err)
		}
		var holder crypto.JWK
		if err := json.Unmarshal(raw, &holder); err != nil {
			t.Fatalf("decode cnf.jwk: %v", err)
		}
		thumbprints[holder.Thumbprint()] = struct{}{}
	}
	if len(thumbprints) != 2 {
		t.Fatalf("expected distinct cnf.jwk bindings, got %d unique thumbprints", len(thumbprints))
	}
	if len(subjects) != 1 || len(vcts) != 1 {
		t.Fatalf("batch credentials must share subject/vct dataset; subjects=%v vcts=%v", subjects, vcts)
	}
	// SD-JWT VC draft 11 Section 3.2.2.2: "The Issuer MAY use it to provide the
	// Subject identifier known by the Issuer." That identifier is the Mock IdP
	// user id the offer was created for, which the Mock IdP also issues as an
	// ID Token's sub.
	if _, ok := subjects[walletUserID]; !ok {
		t.Fatalf("sub = %v, want the Mock IdP user id %q", subjects, walletUserID)
	}
}

func TestCredentialRejectsDuplicateProofKeysInBatch(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, walletUserID, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	proofJWT := createWalletProofJWT(t, fetchCNonce(t, server.URL, accessToken), walletUserID, testIssuerAudience)
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": identifier,
			"proofs":                map[string]interface{}{"jwt": []string{proofJWT, proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusBadRequest)
	if errorCode := asString(t, decodeJSONMap(t, resp)["error"]); errorCode != "invalid_proof" {
		t.Fatalf("duplicate proof key error = %q, want invalid_proof", errorCode)
	}
}

func TestCredentialRejectsProofsExceedingBatchSize(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, walletUserID, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	cNonce := fetchCNonce(t, server.URL, accessToken)
	proofs := make([]string, 0, batchCredentialIssuanceBatchSize+1)
	for i := 0; i < batchCredentialIssuanceBatchSize+1; i++ {
		proofs = append(proofs, createWalletProofJWT(t, cNonce, walletUserID, testIssuerAudience))
	}
	resp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": identifier,
			"proofs":                map[string]interface{}{"jwt": proofs},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusBadRequest)
	if errorCode := asString(t, decodeJSONMap(t, resp)["error"]); errorCode != "invalid_proof" {
		t.Fatalf("oversize batch error = %q, want invalid_proof", errorCode)
	}
}

func TestProofJWKRejectsAllPrivateMaterial(t *testing.T) {
	for name, privateMember := range map[string]interface{}{
		"d":   "private",
		"p":   "prime",
		"q":   "prime",
		"dp":  "crt",
		"dq":  "crt",
		"qi":  "crt",
		"oth": []map[string]string{{"r": "factor"}},
		"k":   "symmetric-secret",
	} {
		t.Run(name, func(t *testing.T) {
			jwk := map[string]interface{}{
				"kty": "RSA",
				"n":   "AQAB",
				"e":   "AQAB",
				name:  privateMember,
			}
			if _, err := parseProofJWK(jwk); err == nil {
				t.Fatalf("expected private JWK member %q to be rejected", name)
			}
		})
	}
}

func TestProofJOSEHeaderRequiresExactlyOneSupportedKeyReference(t *testing.T) {
	publicJWK := map[string]interface{}{
		"kty": "RSA",
		"n":   "AQAB",
		"e":   "AQAB",
	}
	for name, header := range map[string]map[string]interface{}{
		"missing": {},
		"multiple": {
			"jwk": publicJWK,
			"kid": "did:example:holder#key-1",
		},
		"kid that is not a DID URL of a listed method": {
			"kid": "did:example:holder#key-1",
		},
		"unsupported x5c": {
			"x5c": []string{"certificate"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := proofVerificationKeyFromHeader(header, []string{"jwk"}); err == nil {
				t.Fatalf("expected JOSE key-reference header %#v to be rejected", header)
			}
		})
	}
}

// TestProofKeyReferenceFollowsBindingMethods covers OID4VCI 1.0 Appendix F.1
// against Section 12.2.4. A configuration that lists jwk or cose_key takes the
// key in the jwk header. One that lists only DID methods takes "a DID URL
// which identifies a particular key in the DID Document that the Credential
// is to be bound to" in kid, of a method it lists, and the key it returns
// carries that DID URL.
func TestProofKeyReferenceFollowsBindingMethods(t *testing.T) {
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("create key set: %v", err)
	}
	publicJWK, _ := keySet.GetJWKByID(keySet.ECKeyID())
	didJWK, err := vc.DIDJWKFromJSON(publicJWK)
	if err != nil {
		t.Fatalf("derive did:jwk: %v", err)
	}
	didKey, err := vc.DIDKeyFromECPublicKey(keySet.ECPublicKey())
	if err != nil {
		t.Fatalf("derive did:key: %v", err)
	}
	didMethods := w3cBindingMethods()

	for name, kid := range map[string]string{
		"did:jwk": vc.DefaultVerificationMethodID(didJWK),
		"did:key": vc.DefaultVerificationMethodID(didKey),
	} {
		t.Run(name+" kid is resolved", func(t *testing.T) {
			_, algPrefix, resolved, err := proofVerificationKeyFromHeader(map[string]interface{}{"kid": kid}, didMethods)
			if err != nil {
				t.Fatalf("proofVerificationKeyFromHeader: %v", err)
			}
			if algPrefix != "ES" {
				t.Fatalf("algorithm prefix = %q, want ES", algPrefix)
			}
			if resolved.Kid != kid {
				t.Fatalf("resolved key kid = %q, want the DID URL %q", resolved.Kid, kid)
			}
			if resolved.Thumbprint() != publicJWK.Thumbprint() {
				t.Fatal("the key resolved from the DID URL is not the key the DID holds")
			}
			holderDID, err := holderDIDFromProofKey(&resolved)
			if err != nil {
				t.Fatalf("holderDIDFromProofKey: %v", err)
			}
			if want, _, _ := strings.Cut(kid, "#"); holderDID != want {
				t.Fatalf("holder DID = %q, want %q", holderDID, want)
			}
		})
	}

	for name, testCase := range map[string]struct {
		header         map[string]interface{}
		bindingMethods []string
		want           string
	}{
		"jwk header for a DID-bound configuration": {
			header:         map[string]interface{}{"jwk": publicJWK},
			bindingMethods: didMethods,
			want:           "binds the Credential to a DID",
		},
		"DID URL kid for a jwk-bound configuration": {
			header:         map[string]interface{}{"kid": vc.DefaultVerificationMethodID(didJWK)},
			bindingMethods: []string{"jwk"},
			want:           "not a DID URL of a method in cryptographic_binding_methods_supported",
		},
		"DID URL of a method the configuration does not list": {
			header:         map[string]interface{}{"kid": "did:web:wallet.example#key-1"},
			bindingMethods: didMethods,
			want:           "not a DID URL of a method in cryptographic_binding_methods_supported",
		},
		"kid that is a key id, not a DID URL": {
			header:         map[string]interface{}{"kid": "wallet-key-1"},
			bindingMethods: didMethods,
			want:           "not a DID URL of a method in cryptographic_binding_methods_supported",
		},
		"DID with no fragment naming a key": {
			header:         map[string]interface{}{"kid": didJWK},
			bindingMethods: didMethods,
			want:           "INVALID_VERIFICATION_METHOD",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := proofVerificationKeyFromHeader(testCase.header, testCase.bindingMethods)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("error = %v, want one containing %q", err, testCase.want)
			}
		})
	}

	for _, bindingMethods := range [][]string{{"jwk"}, {"cose_key"}} {
		if _, _, _, err := proofVerificationKeyFromHeader(map[string]interface{}{"jwk": publicJWK}, bindingMethods); err != nil {
			t.Fatalf("a %v configuration must take the key in jwk: %v", bindingMethods, err)
		}
	}
	if _, err := holderDIDFromProofKey(&publicJWK); err == nil {
		t.Fatal("a key that no DID URL named must not yield a holder DID")
	}
}

// TestW3CConfigurationsAreBoundToADID covers OID4VCI 1.0 Section 12.2.4 for
// the VC Data Model 1.1 configurations: "When the Cryptographic Key Binding
// method is a DID, valid values are a did: prefix followed by a method-name".
// The Credential Endpoint then refuses a proof that carries the key in jwk
// with invalid_proof.
func TestW3CConfigurationsAreBoundToADID(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	metadataResp, err := http.Get(server.URL + "/.well-known/openid-credential-issuer/oid4vci")
	if err != nil {
		t.Fatalf("issuer metadata request failed: %v", err)
	}
	assertStatus(t, metadataResp, http.StatusOK)
	configurations, _ := decodeJSONMap(t, metadataResp)["credential_configurations_supported"].(map[string]interface{})
	for configurationID, want := range map[string]string{
		"UniversityDegreeCredentialJWT":   `["did:jwk","did:key"]`,
		"UniversityDegreeCredentialJWTLD": `["did:jwk","did:key"]`,
		"UniversityDegreeCredentialLDP":   `["did:jwk","did:key"]`,
		"UniversityDegreeCredential":      `["jwk"]`,
		"MobileDrivingLicenceMsoMdoc":     `["cose_key"]`,
	} {
		configuration, _ := configurations[configurationID].(map[string]interface{})
		if got := asString(t, configuration["cryptographic_binding_methods_supported"]); got != want {
			t.Fatalf("%s cryptographic_binding_methods_supported = %s, want %s", configurationID, got, want)
		}
	}

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredentialJWT"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
	proofJWT := createWalletProofJWT(t, fetchCNonce(t, server.URL, accessToken), asString(t, offerPayload["wallet_user_id"]), testIssuerAudience)
	credentialResp := postJSONWithHeaders(
		t,
		server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredentialJWT",
			"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, credentialResp, http.StatusBadRequest)
	credentialPayload := decodeJSONMap(t, credentialResp)
	if got := asString(t, credentialPayload["error"]); got != "invalid_proof" {
		t.Fatalf("error = %q, want invalid_proof", got)
	}
	if description := asString(t, credentialPayload["error_description"]); !strings.Contains(description, "binds the Credential to a DID") {
		t.Fatalf("error_description = %q, want it to name the DID binding", description)
	}
}

func TestDeferredRequestIgnoresUnknownParametersAndRejectsDuplicates(t *testing.T) {
	var decoded deferredCredentialRequest
	if err := decodeRequestObject(
		strings.NewReader(`{"transaction_id":"tx-1","extension":{"value":true}}`),
		&decoded,
		"deferred credential request",
	); err != nil {
		t.Fatalf("unknown deferred request parameter must be ignored: %v", err)
	}
	if decoded.TransactionID != "tx-1" {
		t.Fatalf("transaction_id = %q, want tx-1", decoded.TransactionID)
	}
	if err := decodeRequestObject(
		strings.NewReader(`{"transaction_id":"tx-1","transaction_id":"tx-2"}`),
		&decoded,
		"deferred credential request",
	); err == nil {
		t.Fatal("expected repeated deferred request parameter to be rejected")
	}
}

func TestProofAlgorithmMustBeAdvertisedForConfiguration(t *testing.T) {
	plugin := NewPlugin()
	proofJWT := createWalletProofJWT(t, "nonce", "did:example:wallet:alice", testIssuerAudience)
	_, _, _, err := plugin.validateProofJWT(
		credentialProof{ProofType: "jwt", JWT: proofJWT},
		testIssuerAudience,
		"",
		[]string{"ES256"},
		[]string{"jwk"},
	)
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("expected unadvertised proof algorithm rejection, got %v", err)
	}
}

// TestProofIssFollowsClientID covers OID4VCI 1.0 Appendix F.1: a jwt proof's
// iss "MUST be the client_id of the Client making the Credential request" and
// "MUST be omitted if the access token ... was obtained from a Pre-Authorized
// Code Flow through anonymous access to the token endpoint".
func TestProofIssFollowsClientID(t *testing.T) {
	for name, tc := range map[string]struct {
		tokenClientID string
		proofIss      string
		wantStatus    int
	}{
		"anonymous access, no iss":       {"", "", http.StatusOK},
		"anonymous access, iss present":  {"", "wallet-client", http.StatusBadRequest},
		"client_id sent, matching iss":   {"wallet-client", "wallet-client", http.StatusOK},
		"client_id sent, no iss":         {"wallet-client", "", http.StatusOK},
		"client_id sent, iss differs":    {"wallet-client", "other-client", http.StatusBadRequest},
		"client_id sent, iss is the DID": {"wallet-client", "did:example:wallet:attacker", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			defer server.Close()

			offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
				"credential_configuration_ids": []string{"UniversityDegreeCredential"},
			})
			assertStatus(t, offerResp, http.StatusCreated)
			offerPayload := decodeJSONMap(t, offerResp)
			form := url.Values{
				"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
				"pre-authorized_code": {asString(t, offerPayload["pre_authorized_code"])},
			}
			if tc.tokenClientID != "" {
				form.Set("client_id", tc.tokenClientID)
			}
			tokenResp, err := http.PostForm(server.URL+"/oid4vci/token", form)
			if err != nil {
				t.Fatalf("token request failed: %v", err)
			}
			assertStatus(t, tokenResp, http.StatusOK)
			accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])
			cNonce := fetchCNonce(t, server.URL, accessToken)
			proofJWT := createWalletProofJWTWithIss(t, cNonce, testIssuerAudience, tc.proofIss)

			credentialResp := postJSONWithHeaders(t, server.URL+"/oid4vci/credential", map[string]interface{}{
				"credential_configuration_id": "UniversityDegreeCredential",
				"proofs":                      map[string]interface{}{"jwt": []string{proofJWT}},
			}, map[string]string{"Authorization": "Bearer " + accessToken})
			assertStatus(t, credentialResp, tc.wantStatus)
			if tc.wantStatus == http.StatusBadRequest {
				payload := decodeJSONMap(t, credentialResp)
				if asString(t, payload["error"]) != "invalid_proof" {
					t.Fatalf("expected invalid_proof, got %v", payload["error"])
				}
			}
		})
	}
}

// createWalletProofJWTWithIss builds an ES256 proof whose iss is iss, or which
// carries no iss when iss is empty.
func createWalletProofJWTWithIss(t *testing.T, nonce string, audience string, iss string) string {
	t.Helper()
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"aud":   audience,
		"nonce": nonce,
		"iat":   now.Unix(),
		"exp":   now.Add(3 * time.Minute).Unix(),
	}
	if iss != "" {
		claims["iss"] = iss
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header["jwk"] = crypto.JWKFromECPublicKey(&holderKey.PublicKey, "")
	signed, err := token.SignedString(holderKey)
	if err != nil {
		t.Fatalf("sign proof jwt: %v", err)
	}
	return signed
}

func TestNotificationRejectsConflictingTerminalEvent(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	accessToken, notificationID := issueCredentialForNotification(t, env)
	headers := map[string]string{"Authorization": "Bearer " + accessToken}

	accepted := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/notification", map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_accepted",
	}, headers)
	assertStatus(t, accepted, http.StatusNoContent)
	_ = accepted.Body.Close()

	conflict := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/notification", map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_failure",
	}, headers)
	assertStatus(t, conflict, http.StatusBadRequest)
	if errorCode := asString(t, decodeJSONMap(t, conflict)["error"]); errorCode != "invalid_notification_request" {
		t.Fatalf("notification conflict error = %q, want invalid_notification_request", errorCode)
	}

	deleted := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/notification", map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_deleted",
	}, headers)
	assertStatus(t, deleted, http.StatusNoContent)
	_ = deleted.Body.Close()
}

// TestAuthorizationCodeWithoutCredentialAuthorizationIsRefused checks that a
// code from a plain OpenID Connect login, which named no Credential
// Configuration, cannot be redeemed for an issuance access token.
func TestAuthorizationCodeWithoutCredentialAuthorizationIsRefused(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	clientID := "oidc-login-client"
	redirectURI := "https://app.example/callback"
	env.IDP.RegisterClient(&models.Client{
		ID:           clientID,
		Public:       true,
		RedirectURIs: []string{redirectURI},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"openid", "profile"},
	})
	authCode, err := env.IDP.CreateAuthorizationCode(
		clientID, "alice", redirectURI, "openid profile", "", "", "", "", "", time.Now(),
	)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {authCode.Code},
		"client_id":    {clientID},
		"redirect_uri": {redirectURI},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	assertStatus(t, resp, http.StatusBadRequest)
	var payload map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] != "invalid_grant" {
		t.Fatalf("error = %v, want invalid_grant", payload["error"])
	}
	if _, issued := payload["access_token"]; issued {
		t.Fatalf("token endpoint issued an access token for an unscoped code: %v", payload)
	}
}

func TestAuthorizationCodeRedemptionIsAtomic(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	clientID := "oid4vci-concurrent-code-client"
	redirectURI := "https://wallet.example/callback"
	env.IDP.RegisterClient(&models.Client{
		ID:           clientID,
		Public:       true,
		RedirectURIs: []string{redirectURI},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"vc:mdl"},
	})
	authCode, err := env.IDP.CreateAuthorizationCode(
		clientID, "alice", redirectURI, "vc:mdl", "", "", "", "", "", time.Now(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.IDP.BindCredentialConfigurationIDs(authCode.Code, []string{defaultCredentialConfigurationID}); err != nil {
		t.Fatal(err)
	}

	type redemptionResult struct {
		Status int
		Error  string
	}
	results := make(chan redemptionResult, 2)
	var redeemers sync.WaitGroup
	for range 2 {
		redeemers.Add(1)
		go func() {
			defer redeemers.Done()
			resp, requestErr := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
				"grant_type":   {"authorization_code"},
				"code":         {authCode.Code},
				"client_id":    {clientID},
				"redirect_uri": {redirectURI},
			})
			if requestErr != nil {
				results <- redemptionResult{}
				return
			}
			defer resp.Body.Close()
			payload := make(map[string]interface{})
			_ = json.NewDecoder(resp.Body).Decode(&payload)
			results <- redemptionResult{Status: resp.StatusCode, Error: strings.TrimSpace(fmt.Sprint(payload["error"]))}
		}()
	}
	redeemers.Wait()
	close(results)
	successes := 0
	rejections := 0
	for result := range results {
		switch result.Status {
		case http.StatusOK:
			successes++
		case http.StatusBadRequest:
			rejections++
			if result.Error != "invalid_grant" {
				t.Fatalf("authorization code replay error = %q, want invalid_grant", result.Error)
			}
		default:
			t.Fatalf("unexpected authorization code redemption status %d", result.Status)
		}
	}
	if successes != 1 || rejections != 1 {
		t.Fatalf("authorization code redemptions: successes=%d rejections=%d, want 1 each", successes, rejections)
	}
}

func issuePreAuthorizedGrantWithAuthorizationDetails(
	t *testing.T,
	serverURL string,
	offeredConfigurationIDs []string,
	requestedConfigurationIDs []string,
) (string, string, string, map[string]interface{}) {
	t.Helper()
	offerResp := postJSON(t, serverURL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": offeredConfigurationIDs,
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	details := make([]map[string]interface{}, 0, len(requestedConfigurationIDs))
	for _, configurationID := range requestedConfigurationIDs {
		details = append(details, map[string]interface{}{
			"type":                        "openid_credential",
			"credential_configuration_id": configurationID,
			"locations":                   []string{testIssuerAudience},
		})
	}
	rawDetails, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	tokenResp, err := http.PostForm(serverURL+"/oid4vci/token", url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code":   {asString(t, offer["pre_authorized_code"])},
		"authorization_details": {string(rawDetails)},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeJSONMap(t, tokenResp)
	return asString(t, tokenPayload["access_token"]),
		asString(t, offer["wallet_user_id"]),
		credentialIdentifierFromTokenResponse(t, tokenPayload),
		tokenPayload
}

func credentialIdentifierFromTokenResponse(t *testing.T, payload map[string]interface{}) string {
	t.Helper()
	details, ok := payload["authorization_details"].([]interface{})
	if !ok || len(details) == 0 {
		t.Fatalf("token response missing authorization_details: %v", payload)
	}
	detail, ok := details[0].(map[string]interface{})
	if !ok {
		t.Fatalf("authorization_details item is %T", details[0])
	}
	identifiers, ok := detail["credential_identifiers"].([]interface{})
	if !ok || len(identifiers) == 0 {
		t.Fatalf("authorization_details missing credential_identifiers: %v", detail)
	}
	return asString(t, identifiers[0])
}

func issueCredentialForNotification(t *testing.T, env *oid4vciTestEnvironment) (string, string) {
	t.Helper()
	accessToken, walletUserID, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		env.Server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	proofJWT := createWalletProofJWT(
		t,
		fetchCNonce(t, env.Server.URL, accessToken),
		walletUserID,
		testIssuerAudience,
	)
	resp := postJSONWithHeaders(
		t,
		env.Server.URL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_identifier": identifier,
			"proofs":                map[string]interface{}{"jwt": []string{proofJWT}},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, resp, http.StatusOK)
	payload := decodeJSONMap(t, resp)
	_ = firstCredential(t, payload)
	notificationID := asString(t, payload["notification_id"])
	if notificationID == "" {
		t.Fatal("credential response missing notification_id")
	}
	return accessToken, notificationID
}

// createWalletDIDProofJWT builds a jwt proof for a DID-bound Credential
// Configuration: its kid is a DID URL of the given method that names a new
// wallet key, and it has no jwk header (OID4VCI 1.0 Appendix F.1).
func createWalletDIDProofJWT(t *testing.T, nonce string, audience string, algorithm string, didMethod string) string {
	t.Helper()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet key set: %v", err)
	}
	keyID := keySet.RSAKeyID()
	var signingMethod jwt.SigningMethod = jwt.SigningMethodRS256
	signingKey := interface{}(keySet.RSAPrivateKey())
	if algorithm == "ES256" {
		keyID = keySet.ECKeyID()
		signingMethod = jwt.SigningMethodES256
		signingKey = keySet.ECPrivateKey()
	}
	var did string
	switch {
	case didMethod == "did:jwk":
		publicJWK, found := keySet.GetJWKByID(keyID)
		if !found {
			t.Fatalf("wallet %s jwk is unavailable", algorithm)
		}
		did, err = vc.DIDJWKFromJSON(publicJWK)
	case algorithm == "ES256":
		did, err = vc.DIDKeyFromECPublicKey(keySet.ECPublicKey())
	default:
		did, err = vc.DIDKeyFromRSAPublicKey(keySet.RSAPublicKey())
	}
	if err != nil {
		t.Fatalf("derive %s: %v", didMethod, err)
	}
	now := time.Now().UTC()
	token := jwt.NewWithClaims(signingMethod, jwt.MapClaims{
		"aud":   audience,
		"nonce": nonce,
		"iat":   now.Unix(),
		"exp":   now.Add(3 * time.Minute).Unix(),
	})
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header["kid"] = vc.DefaultVerificationMethodID(did)
	signed, err := token.SignedString(signingKey)
	if err != nil {
		t.Fatalf("sign proof jwt: %v", err)
	}
	return signed
}

func createWalletProofJWT(t *testing.T, nonce string, subject string, audience string) string {
	return createWalletProofJWTWithAlgorithm(t, nonce, subject, audience, "RS256")
}

func createWalletProofJWTWithAlgorithm(t *testing.T, nonce string, subject string, audience string, algorithm string) string {
	t.Helper()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet key set: %v", err)
	}
	keyID := keySet.RSAKeyID()
	var signingMethod jwt.SigningMethod = jwt.SigningMethodRS256
	signingKey := interface{}(keySet.RSAPrivateKey())
	if algorithm == "ES256" {
		keyID = keySet.ECKeyID()
		signingMethod = jwt.SigningMethodES256
		signingKey = keySet.ECPrivateKey()
	}
	publicJWK, found := keySet.GetJWKByID(keyID)
	if !found {
		t.Fatalf("wallet %s jwk is unavailable", algorithm)
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"aud":   audience,
		"nonce": nonce,
		"iat":   now.Unix(),
		"exp":   now.Add(3 * time.Minute).Unix(),
		"jti":   "proof-" + subject,
	}
	token := jwt.NewWithClaims(signingMethod, claims)
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header["jwk"] = publicJWK
	signed, err := token.SignedString(signingKey)
	if err != nil {
		t.Fatalf("sign proof jwt: %v", err)
	}
	return signed
}

func fetchCNonce(t *testing.T, serverURL string, _ string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, serverURL+"/oid4vci/nonce", nil)
	if err != nil {
		t.Fatalf("build nonce request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("nonce request failed: %v", err)
	}
	assertStatus(t, resp, http.StatusOK)
	payload := decodeJSONMap(t, resp)
	cNonce := asString(t, payload["c_nonce"])
	if cNonce == "" {
		t.Fatal("nonce response missing c_nonce")
	}
	return cNonce
}

func assertTokenResponseHasNoCredentialNonce(t *testing.T, payload map[string]interface{}) {
	t.Helper()
	if _, found := payload["c_nonce"]; found {
		t.Fatal("token response must not contain c_nonce")
	}
	if _, found := payload["c_nonce_expires_in"]; found {
		t.Fatal("token response must not contain c_nonce_expires_in")
	}
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newTestEnvironment(t).Server
}

type oid4vciTestEnvironment struct {
	Server       *httptest.Server
	Plugin       *Plugin
	IDP          *mockidp.MockIdP
	LookingGlass *lookingglass.Engine
}

func newTestEnvironment(t *testing.T) *oid4vciTestEnvironment {
	t.Helper()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	idp := mockidp.NewMockIdP(keySet)
	lookingGlass := lookingglass.NewEngine()
	testPlugin := NewPlugin()
	if err := testPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL:      "http://localhost:8080",
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: lookingGlass,
	}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}

	router := chi.NewRouter()
	router.Route("/oid4vci", func(r chi.Router) {
		testPlugin.RegisterRoutes(r)
	})
	testPlugin.RegisterOriginRoutes(router)
	return &oid4vciTestEnvironment{
		Server:       httptest.NewServer(router),
		Plugin:       testPlugin,
		IDP:          idp,
		LookingGlass: lookingGlass,
	}
}

func postJSON(t *testing.T, endpoint string, payload map[string]interface{}) *http.Response {
	t.Helper()
	return postJSONWithHeaders(t, endpoint, payload, nil)
}

func postJSONWithHeaders(t *testing.T, endpoint string, payload map[string]interface{}, headers map[string]string) *http.Response {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("execute request: %v", err)
	}
	return resp
}

func assertStatus(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("expected status %d, got %d", status, resp.StatusCode)
	}
}

func decodeJSONMap(t *testing.T, resp *http.Response) map[string]interface{} {
	t.Helper()
	defer resp.Body.Close()
	var payload map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	return payload
}

func firstCredential(t *testing.T, payload map[string]interface{}) interface{} {
	t.Helper()
	credentials, ok := payload["credentials"].([]interface{})
	if !ok || len(credentials) == 0 {
		t.Fatalf("expected non-empty credentials array, got %v", payload["credentials"])
	}
	credentialObject, ok := credentials[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected credentials element to be an object, got %T", credentials[0])
	}
	credential, found := credentialObject["credential"]
	if !found {
		t.Fatal("credentials element is missing credential")
	}
	return credential
}

func asString(t *testing.T, value interface{}) string {
	t.Helper()
	switch typed := value.(type) {
	case string:
		return typed
	case map[string]interface{}, []interface{}:
		serialized, err := json.Marshal(typed)
		if err != nil {
			t.Fatalf("marshal json value: %v", err)
		}
		return string(serialized)
	default:
		return fmt.Sprint(value)
	}
}

// TestTokenEndpointReportsEachRefusal checks that a token request the
// authorization server refuses leaves a Looking Glass event carrying the
// error it answered with, for each grant type and for an unsupported one.
// RFC 6749 Section 5.2 defines invalid_grant ("The provided authorization
// grant (e.g., authorization code, resource owner credentials) or refresh
// token is invalid, expired, revoked, does not match the redirection URI
// used in the authorization request, or was issued to another client.") and
// unsupported_grant_type ("The authorization grant type is not supported by
// the authorization server.").
func TestTokenEndpointReportsEachRefusal(t *testing.T) {
	env := newTestEnvironment(t)
	cases := []struct {
		name string
		form url.Values
		code string
	}{
		{
			name: "authorization code that was never issued",
			form: url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {"never-issued"},
				"client_id":     {"public-app"},
				"redirect_uri":  {"http://localhost:3000/callback"},
				"code_verifier": {strings.Repeat("v", 43)},
			},
			code: "invalid_grant",
		},
		{
			name: "pre-authorized code that was never issued",
			form: url.Values{
				"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
				"pre-authorized_code": {"never-issued"},
			},
			code: "invalid_grant",
		},
		{
			name: "refresh token that was never issued",
			form: url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {"never-issued"},
				"client_id":     {"public-app"},
			},
			code: "invalid_grant",
		},
		{
			name: "grant type this server does not support",
			form: url.Values{"grant_type": {"client_credentials"}},
			code: "unsupported_grant_type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session, _, err := env.LookingGlass.CreateSession("oid4vci", "token")
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPost, env.Server.URL+"/oid4vci/token", strings.NewReader(tc.form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Looking-Glass-Session", session.ID)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, resp, http.StatusBadRequest)
			payload := decodeJSONMap(t, resp)
			if payload["error"] != tc.code {
				t.Fatalf("error = %v, want %s", payload["error"], tc.code)
			}

			stored, ok := env.LookingGlass.GetSession(session.ID)
			if !ok || len(stored.Events) != 1 {
				t.Fatalf("session holds %d events, want the one refusal", len(stored.Events))
			}
			event := stored.Events[0]
			if event.Title != "Token Request Refused" || event.Type != lookingglass.EventTypeSecurityWarning {
				t.Fatalf("event = %q (%s)", event.Title, event.Type)
			}
			if event.Data["error"] != tc.code || event.Data["error_description"] != payload["error_description"] {
				t.Fatalf("event reports %v / %v, response said %v / %v",
					event.Data["error"], event.Data["error_description"], payload["error"], payload["error_description"])
			}
			if event.Data["grant_type"] != tc.form.Get("grant_type") {
				t.Fatalf("event grant_type = %v", event.Data["grant_type"])
			}
			if len(event.Annotations) != 1 || event.Annotations[0].Reference != "RFC 6749 Section 5.2" {
				t.Fatalf("annotations = %+v", event.Annotations)
			}
		})
	}
}

// TestTokenEndpointChallengesFailedClientAuthentication covers RFC 6749
// Section 5.2: "If the client attempted to authenticate via the
// "Authorization" request header field, the authorization server MUST
// respond with an HTTP 401 (Unauthorized) status code and include the
// "WWW-Authenticate" response header field matching the authentication
// scheme used by the client." A client that sent Bearer also gets a Bearer
// challenge, with a realm: RFC 6750 Section 3, "This scheme MUST be followed
// by one or more auth-param values."
func TestTokenEndpointChallengesFailedClientAuthentication(t *testing.T) {
	env := newTestEnvironment(t)
	cases := map[string]struct {
		authorization string
		challenges    []string
	}{
		"Basic with a wrong secret": {
			authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("demo-app:wrong")),
			challenges:    []string{`Basic realm="oid4vci"`},
		},
		"Bearer": {
			authorization: "Bearer not-a-client-credential",
			challenges:    []string{`Basic realm="oid4vci"`, `Bearer realm="oid4vci"`},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			form := url.Values{
				"grant_type":   {"authorization_code"},
				"code":         {"never-issued"},
				"redirect_uri": {"http://localhost:3000/callback"},
			}
			if !strings.HasPrefix(tc.authorization, "Basic ") {
				form.Set("client_id", "demo-app")
			}
			req, err := http.NewRequest(http.MethodPost, env.Server.URL+"/oid4vci/token", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Authorization", tc.authorization)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, resp, http.StatusUnauthorized)
			if got := resp.Header.Values("WWW-Authenticate"); strings.Join(got, "\n") != strings.Join(tc.challenges, "\n") {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.challenges)
			}
			if payload := decodeJSONMap(t, resp); payload["error"] != "invalid_client" {
				t.Fatalf("error = %v, want invalid_client", payload["error"])
			}
		})
	}
}
