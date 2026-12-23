package clientaddr

import (
	"net/http/httptest"
	"testing"
)

func TestFromRequestRejectsHeadersFromPublicPeer(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/api", nil)
	request.RemoteAddr = "203.0.113.10:443"
	request.Header.Set("Fly-Client-IP", "198.51.100.20")
	request.Header.Set("X-Forwarded-For", "198.51.100.21")

	if got := FromRequest(request); got != "203.0.113.10" {
		t.Fatalf("FromRequest() = %q, want direct public peer", got)
	}
}

func TestFromRequestTrustsHeadersFromPrivateProxy(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/api", nil)
	request.RemoteAddr = "172.16.0.4:8080"
	request.Header.Set("Fly-Client-IP", "198.51.100.20")

	if got := FromRequest(request); got != "198.51.100.20" {
		t.Fatalf("FromRequest() = %q, want Fly client address", got)
	}
}

func TestFromRequestUsesFirstForwardedAddress(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/api", nil)
	request.RemoteAddr = "127.0.0.1:8080"
	request.Header.Set("X-Forwarded-For", "198.51.100.21, 172.16.0.4")

	if got := FromRequest(request); got != "198.51.100.21" {
		t.Fatalf("FromRequest() = %q, want first forwarded address", got)
	}
}

func TestFromRequestFallsBackFromMalformedProxyHeader(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/api", nil)
	request.RemoteAddr = "10.0.0.4:8080"
	request.Header.Set("Fly-Client-IP", "not-an-ip")

	if got := FromRequest(request); got != "10.0.0.4" {
		t.Fatalf("FromRequest() = %q, want direct proxy address", got)
	}
}

func TestNetworkCountsAnIPv6ClientByItsSlash64(t *testing.T) {
	cases := map[string]string{
		"203.0.113.10:443":           "203.0.113.10",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::2]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:443":      "2001:db8:1:3::/64",
		"[::ffff:203.0.113.10]:443":  "203.0.113.10",
		"not an address":             "",
	}
	for remote, want := range cases {
		request := httptest.NewRequest("GET", "https://example.test/api", nil)
		request.RemoteAddr = remote
		if got := Network(request); got != want {
			t.Errorf("Network(%q) = %q, want %q", remote, got, want)
		}
	}
}
