package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tests in this file cover the hosted wallet as an OAuth client of RFC
// 8414 (Authorization Server Metadata) and RFC 9207 (Authorization Server
// Issuer Identification).

// RFC 9207 Section 2.4: "This comparison MUST use simple string comparison as
// defined in Section 6.2.1 of [RFC3986]. If the value does not match the
// expected issuer identifier, clients MUST reject the authorization response
// and MUST NOT proceed with the authorization grant." "Clients MUST reject
// authorization responses without the iss parameter from authorization
// servers that do support the parameter according to the client's
// configuration. Clients SHOULD discard authorization responses with the iss
// parameter from authorization servers that do not indicate their support
// for the parameter."
func TestAuthorizationResponseIssValidation(t *testing.T) {
	const issuer = "https://as.example/tenant"
	for name, tc := range map[string]struct {
		response  string
		supported bool
		haip      bool
		accepted  bool
	}{
		"identical":                               {issuer, true, false, true},
		"identical, on the HAIP path":             {issuer, true, true, true},
		"a trailing slash added":                  {issuer + "/", true, false, false},
		"the host in another case":                {"https://AS.example/tenant", true, false, false},
		"a path character percent-encoded":        {"https://as.example/%74enant", true, false, false},
		"white space around the value":            {" " + issuer + " ", true, false, false},
		"another issuer":                          {"https://attacker.example", true, false, false},
		"absent, support announced":               {"", true, false, false},
		"absent, on the HAIP path":                {"", false, true, false},
		"absent, support not announced":           {"", false, false, true},
		"present, support not announced":          {issuer, false, false, false},
		"present, support not announced, on HAIP": {issuer, false, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := validateAuthorizationResponseIss(issuer, tc.response, tc.supported, tc.haip)
			if tc.accepted && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.accepted && err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// RFC 9207 Section 2.4: "For error responses, clients MUST NOT assume that
// the error originates from the intended authorization server." and "clients
// MUST retain state about whether each authorization server supports the iss
// parameter." The callback checks iss against what the wallet kept for the
// authorization server it sent the request to, before it reads error or code,
// and sends no Token Request for a response it refuses.
func TestOID4VCICallbackValidatesIssBeforeItReadsTheResponse(t *testing.T) {
	t.Parallel()

	const walletBaseURL = "https://wallet.example"
	var tokenRequests atomic.Int32
	mux := http.NewServeMux()
	testServer := httptest.NewServer(mux)
	defer testServer.Close()
	issuer := testServer.URL + "/issuer"
	mux.HandleFunc("/issuer/token", func(w http.ResponseWriter, r *http.Request) {
		tokenRequests.Add(1)
		http.Error(w, "this test expects no Token Request", http.StatusBadRequest)
	})

	server := &walletHarnessServer{
		httpClient:        testServer.Client(),
		walletSessionTTL:  10 * time.Minute,
		wallets:           make(map[string]*walletMaterial),
		oid4vciAuthStates: make(map[string]*pendingOID4VCIAuthState),
	}

	// deliver records what the wallet kept about the authorization server,
	// then delivers an authorization response for that request.
	deliver := func(t *testing.T, issSupported bool, response url.Values) string {
		t.Helper()
		state := "state-" + strings.ReplaceAll(t.Name(), "/", "-")
		server.mu.Lock()
		server.oid4vciAuthStates[state] = &pendingOID4VCIAuthState{
			State:         state,
			ScopeKey:      "req:" + state,
			WalletBaseURL: walletBaseURL,
			ClientID:      "wallet-client",
			RedirectURI:   walletBaseURL + "/api/oid4vci/callback",
			CodeVerifier:  "verifier",
			AuthorizationServerMetadata: &resolvedAuthorizationServerMetadata{
				Issuer:                            issuer,
				TokenEndpoint:                     issuer + "/token",
				AuthorizationResponseIssSupported: issSupported,
			},
			ExpectedIss: issuer,
			CreatedAt:   time.Now().UTC(),
			ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		}
		server.mu.Unlock()
		response.Set("state", state)
		request := httptest.NewRequest(http.MethodGet, walletBaseURL+"/api/oid4vci/callback?"+response.Encode(), nil)
		request.Host = "wallet.example"
		recorder := httptest.NewRecorder()
		server.handleAPIOID4VCICallback(recorder, request)
		if recorder.Code != http.StatusFound {
			t.Fatalf("callback status = %d: %s", recorder.Code, recorder.Body.String())
		}
		location, err := url.Parse(recorder.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if got := location.Query().Get("oid4vci_status"); got != "error" {
			t.Fatalf("oid4vci_status = %q, want error", got)
		}
		return location.Query().Get("oid4vci_message")
	}

	for name, tc := range map[string]struct {
		issSupported bool
		response     url.Values
		want         string
		notWant      string
	}{
		"a code with another issuer's iss": {
			issSupported: true,
			response:     url.Values{"code": {"stolen-code"}, "iss": {"https://attacker.example"}},
			want:         "does not match authorization server issuer",
		},
		"a code with no iss from a server that announces iss": {
			issSupported: true,
			response:     url.Values{"code": {"some-code"}},
			want:         "missing iss",
		},
		"a code with iss from a server that does not announce it": {
			issSupported: false,
			response:     url.Values{"code": {"some-code"}, "iss": {issuer}},
			want:         "does not set authorization_response_iss_parameter_supported",
		},
		"an error with another issuer's iss": {
			issSupported: true,
			response:     url.Values{"error": {"access_denied"}, "error_description": {"the End-User refused"}, "iss": {"https://attacker.example"}},
			want:         "does not match authorization server issuer",
			notWant:      "the End-User refused",
		},
		"an error with no iss from a server that announces iss": {
			issSupported: true,
			response:     url.Values{"error": {"access_denied"}, "error_description": {"the End-User refused"}},
			want:         "missing iss",
			notWant:      "the End-User refused",
		},
		"an error the expected issuer sent": {
			issSupported: true,
			response:     url.Values{"error": {"access_denied"}, "error_description": {"the End-User refused"}, "iss": {issuer}},
			want:         "the End-User refused",
		},
	} {
		t.Run(name, func(t *testing.T) {
			message := deliver(t, tc.issSupported, tc.response)
			if !strings.Contains(message, tc.want) {
				t.Fatalf("message = %q, want it to contain %q", message, tc.want)
			}
			if tc.notWant != "" && strings.Contains(message, tc.notWant) {
				t.Fatalf("message = %q reports the error parameters of a response the wallet refused", message)
			}
		})
	}
	if got := tokenRequests.Load(); got != 0 {
		t.Fatalf("the wallet sent %d Token Requests for responses it refused", got)
	}
}

// RFC 8414 Section 3.1: "An authorization server metadata document MUST be
// queried using an HTTP "GET" request at the previously specified path." and
// "If the issuer identifier value contains a path component, any terminating
// "/" MUST be removed before inserting "/.well-known/" and the well-known URI
// suffix between the host component and the path component." Section 3.3
// then compares the returned issuer with the identifier as it was given, the
// terminating "/" included.
func TestAuthorizationServerMetadataIsQueriedWithGETAtTheInsertedPath(t *testing.T) {
	t.Parallel()

	type seen struct{ method, path string }
	var requests []seen
	mux := http.NewServeMux()
	testServer := httptest.NewServer(mux)
	defer testServer.Close()
	authorizationServer := testServer.URL + "/tenant/as/"
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, seen{r.Method, r.URL.Path})
		if r.Method != http.MethodGet || r.URL.Path != "/.well-known/oauth-authorization-server/tenant/as" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":         authorizationServer,
			"token_endpoint": authorizationServer + "token",
		})
	})

	host, _ := url.Parse(testServer.URL)
	server := &walletHarnessServer{httpClient: testServer.Client(), targetHost: host.Host}
	resolved, err := server.resolveExternalAuthorizationServerMetadata(context.Background(), &resolvedExternalIssuerMetadata{
		CredentialIssuer:     testServer.URL + "/issuer",
		AuthorizationServers: []string{authorizationServer},
	}, "")
	if err != nil {
		t.Fatalf("the metadata was not used: %v (requests: %v)", err, requests)
	}
	if resolved.Issuer != authorizationServer {
		t.Fatalf("issuer = %q, want %q", resolved.Issuer, authorizationServer)
	}
	if len(requests) == 0 {
		t.Fatal("the wallet sent no metadata request")
	}
	if first := requests[0]; first.method != http.MethodGet || first.path != "/.well-known/oauth-authorization-server/tenant/as" {
		t.Fatalf("the metadata request was %s %s, want GET /.well-known/oauth-authorization-server/tenant/as", first.method, first.path)
	}
}

// RFC 8414 Section 4: "Unicode Normalization [USA15] MUST NOT be applied at
// any point to either the JSON string or the string it is to be compared
// against." and "Comparisons between the two strings MUST be performed as a
// Unicode code-point-to-code-point equality comparison."
func TestIssuerIdentifiersAreComparedCodePointByCodePoint(t *testing.T) {
	const issuer = "https://as.example/caf\u00e9"
	if !sameURLIdentifier(issuer, "https://as.example/caf\u00e9") {
		t.Fatal("identical strings were found different")
	}
	for name, other := range map[string]string{
		"the same text in decomposed form": "https://as.example/cafe\u0301",
		"the host in another case":         "https://AS.example/caf\u00e9",
		"a trailing slash":                 issuer + "/",
		"the default port written out":     "https://as.example:443/caf\u00e9",
		"the path percent-encoded":         "https://as.example/caf%C3%A9",
	} {
		if sameURLIdentifier(issuer, other) {
			t.Errorf("%s: %q was found identical to %q", name, other, issuer)
		}
	}
}

const peerConfigurationID = "PeerSDJWT"

// plainAuthorizationCodeIssuer serves a Credential Issuer whose
// authorization server uses the authorization_code grant with PKCE S256 and
// no PAR, and does not announce the iss parameter. listSlashed lists the
// authorization server under an identifier that ends in "/";
// metadataIssuerSuffix is appended to the Credential Issuer Identifier to
// make the issuer value of the authorization server metadata. It returns
// the wallet, the Credential Issuer Identifier and the requests the peer
// has received.
func plainAuthorizationCodeIssuer(t *testing.T, listSlashed bool, metadataIssuerSuffix string) (*walletHarnessServer, *walletMaterial, string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	mux := http.NewServeMux()
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(testServer.Close)

	credentialIssuer := testServer.URL + "/scenarios/peer"
	mux.HandleFunc("GET /.well-known/openid-credential-issuer/scenarios/peer", func(w http.ResponseWriter, _ *http.Request) {
		metadata := map[string]interface{}{
			"credential_issuer":   credentialIssuer,
			"credential_endpoint": credentialIssuer + "/credential",
			"credential_configurations_supported": map[string]interface{}{
				peerConfigurationID: map[string]interface{}{"format": "dc+sd-jwt", "vct": credentialIssuer + "/vct"},
			},
		}
		if listSlashed {
			metadata["authorization_servers"] = []string{credentialIssuer + "/"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metadata)
	})
	// The pattern has no trailing slash, so a request that kept the
	// identifier's terminating "/" is answered 404.
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/scenarios/peer", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                           credentialIssuer + metadataIssuerSuffix,
			"authorization_endpoint":           credentialIssuer + "/authorize",
			"token_endpoint":                   credentialIssuer + "/token",
			"code_challenge_methods_supported": []string{"S256"},
		})
	})

	server := &walletHarnessServer{
		httpClient:        testServer.Client(),
		issuerBaseURL:     testServer.URL,
		oid4vciClientID:   "public-app",
		walletSessionTTL:  10 * time.Minute,
		wallets:           make(map[string]*walletMaterial),
		oid4vciAuthStates: make(map[string]*pendingOID4VCIAuthState),
	}
	wallet, err := server.getOrCreateWallet("req:peer", "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	return server, wallet, credentialIssuer, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func importFromPeer(server *walletHarnessServer, wallet *walletMaterial, credentialIssuer string) (*externalIssuerImportResult, error) {
	return server.startWalletInitiatedIssuance(context.Background(), wallet, externalIssuerImportRequest{
		CredentialIssuer:   credentialIssuer,
		CredentialConfigID: peerConfigurationID,
		WalletBaseURL:      "https://wallet.example",
	})
}

// RFC 8414 Section 3.1: "If the issuer identifier value contains a path
// component, any terminating "/" MUST be removed before inserting
// "/.well-known/" and the well-known URI suffix between the host component
// and the path component." Section 3.3: "If these values are not identical,
// the data contained in the response MUST NOT be used." The wallet runs a
// wallet-initiated import against an authorization server whose identifier
// ends in "/", and against one whose metadata names another issuer.
func TestImportUsesAuthorizationServerMetadataOnlyForItsOwnIdentifier(t *testing.T) {
	t.Parallel()
	const metadataRequest = "GET /.well-known/oauth-authorization-server/scenarios/peer"

	t.Run("an identifier that ends in a slash", func(t *testing.T) {
		server, wallet, credentialIssuer, requests := plainAuthorizationCodeIssuer(t, true, "/")
		result, err := importFromPeer(server, wallet, credentialIssuer)
		if err != nil {
			t.Fatalf("the import was refused: %v (requests: %v)", err, requests())
		}
		if !result.AuthorizationRequired || !strings.HasPrefix(result.AuthorizationURL, credentialIssuer+"/authorize?") {
			t.Fatalf("the import did not reach the authorization endpoint: %+v", result)
		}
		if got := result.AuthorizationServerMetadata["issuer"]; got != credentialIssuer+"/" {
			t.Fatalf("the metadata in use names issuer %v, want %s/", got, credentialIssuer)
		}
		var metadataRequests []string
		for _, request := range requests() {
			if strings.Contains(request, "oauth-authorization-server") {
				metadataRequests = append(metadataRequests, request)
			}
		}
		if len(metadataRequests) != 1 || metadataRequests[0] != metadataRequest {
			t.Fatalf("the metadata requests were %v, want one %q", metadataRequests, metadataRequest)
		}
	})

	t.Run("metadata that names another issuer", func(t *testing.T) {
		server, wallet, credentialIssuer, _ := plainAuthorizationCodeIssuer(t, false, "/")
		result, err := importFromPeer(server, wallet, credentialIssuer)
		if err == nil {
			t.Fatalf("the import went ahead with metadata whose issuer is not the identifier: %+v", result)
		}
		if !strings.Contains(err.Error(), "does not match Issuer URL") {
			t.Fatalf("refused for another reason: %v", err)
		}
		if len(server.oid4vciAuthStates) != 0 {
			t.Fatal("the wallet kept an authorization request it should not have built")
		}
	})
}

// RFC 9207 Section 2.4: "clients MUST retain state about whether each
// authorization server supports the iss parameter." and "Clients SHOULD
// discard authorization responses with the iss parameter from authorization
// servers that do not indicate their support for the parameter." The wallet
// learns at import time that the authorization server does not announce the
// parameter, and judges the response it is handed later by that.
func TestImportDiscardsAnIssResponseFromAServerThatDoesNotAnnounceIt(t *testing.T) {
	t.Parallel()
	server, wallet, credentialIssuer, requests := plainAuthorizationCodeIssuer(t, false, "")
	result, err := importFromPeer(server, wallet, credentialIssuer)
	if err != nil {
		t.Fatalf("the import was refused: %v", err)
	}
	authorizationURL, err := url.Parse(result.AuthorizationURL)
	if err != nil || !result.AuthorizationRequired {
		t.Fatalf("the import did not return an authorization URL: %+v", result)
	}
	state := authorizationURL.Query().Get("state")
	if state == "" || authorizationURL.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("the authorization request carries state %q and code_challenge_method %q", state, authorizationURL.Query().Get("code_challenge_method"))
	}

	response := url.Values{"code": {"some-code"}, "state": {state}, "iss": {credentialIssuer}}
	request := httptest.NewRequest(http.MethodGet, "https://wallet.example/api/oid4vci/callback?"+response.Encode(), nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	server.handleAPIOID4VCICallback(recorder, request)

	var answer map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("the callback did not answer JSON: %s", recorder.Body.String())
	}
	description, _ := answer["error_description"].(string)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(description, "does not set authorization_response_iss_parameter_supported") {
		t.Fatalf("callback status = %d, answer = %v", recorder.Code, answer)
	}
	for _, seen := range requests() {
		if strings.HasPrefix(seen, "POST ") {
			t.Fatalf("the wallet sent %s for a response it discarded", seen)
		}
	}
}
