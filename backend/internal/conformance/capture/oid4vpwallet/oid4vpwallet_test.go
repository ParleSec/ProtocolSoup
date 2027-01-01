package oid4vpwallet

import (
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// TestWalletRedirectRequestIsBuiltOnlyForTheRedirectRoute covers the request
// the conformance client makes for a wallet_redirect_path: the wallet's
// redirect route with one handle, on the wallet the capture names.
func TestWalletRedirectRequestIsBuiltOnlyForTheRedirectRoute(t *testing.T) {
	env := &capture.Env{WalletURL: "https://wallet.example"}

	req, err := walletRedirectRequest(env, "/api/redirect/Zk3_a-9QxT")
	if err != nil {
		t.Fatalf("the redirect route was refused: %v", err)
	}
	if got := req.URL.String(); got != "https://wallet.example/api/redirect/Zk3_a-9QxT" {
		t.Fatalf("request URL = %q", got)
	}

	for _, redirectPath := range []string{
		"",
		"/api/redirect/",
		"/api/redirect",
		"/api/redirect/handle/more",
		"/api/redirect/../decline",
		"/api/redirect/handle?next=1",
		"/api/redirect/handle#fragment",
		"/api/redirect/%2e%2e",
		"/api/redirect/handle\n",
		"/api/redirectother/handle",
		"//other.example/api/redirect/handle",
		"@other.example/api/redirect/handle",
		".other.example/api/redirect/handle",
		"https://other.example/api/redirect/handle",
		"/api/present",
	} {
		if req, err := walletRedirectRequest(env, redirectPath); err == nil {
			t.Fatalf("%q: a request was built for %s", redirectPath, req.URL)
		}
	}
}
