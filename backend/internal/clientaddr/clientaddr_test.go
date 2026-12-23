package clientaddr

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func request(remoteAddr string, headers ...string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "https://example.test/api/protocols", nil)
	req.RemoteAddr = remoteAddr
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	return req
}

func resolver(t *testing.T, header string, own ...string) *Resolver {
	t.Helper()
	r, err := NewResolver(header, own)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A client that connects directly is its own peer; what it writes in a header
// names nobody.
func TestAClientThatConnectsDirectlyCannotNameAnother(t *testing.T) {
	for _, header := range []string{"", "Fly-Client-IP", "X-Real-IP"} {
		req := request("203.0.113.10:443",
			"Fly-Client-IP", "198.51.100.20", "X-Forwarded-For", "198.51.100.21", "X-Real-IP", "198.51.100.22")
		if got := resolver(t, header).Address(req); got != "203.0.113.10" {
			t.Errorf("header %q: Address() = %q, want the peer 203.0.113.10", header, got)
		}
	}
}

// Behind a proxy, a client's own headers reach the service untouched beside
// the one the proxy writes. Only the proxy's is read.
func TestOnlyTheHeaderTheProxyWritesIsRead(t *testing.T) {
	for name, test := range map[string]struct {
		header  string
		headers []string
		want    string
	}{
		"Fly: the proxy sets Fly-Client-IP, the client sent X-Forwarded-For": {
			"Fly-Client-IP",
			[]string{"Fly-Client-IP", "198.51.100.20", "X-Forwarded-For", "192.0.2.66, 198.51.100.20, 66.241.124.1", "X-Real-IP", "192.0.2.66"},
			"198.51.100.20",
		},
		"nginx: the client sent Fly-Client-IP and X-Forwarded-For, nginx appended the peer": {
			"",
			[]string{"Fly-Client-IP", "192.0.2.66", "X-Forwarded-For", "192.0.2.66, 198.51.100.20", "X-Real-IP", "198.51.100.20"},
			"198.51.100.20",
		},
		"nginx, read from X-Real-IP": {
			"X-Real-IP",
			[]string{"X-Forwarded-For", "192.0.2.66, 198.51.100.20", "X-Real-IP", "198.51.100.20"},
			"198.51.100.20",
		},
		"the gateway behind the frontend runtime: two proxies appended": {
			"",
			[]string{"X-Forwarded-For", "192.0.2.66, 198.51.100.20, 172.18.0.5"},
			"198.51.100.20",
		},
		"X-Forwarded-For sent as two header lines": {
			"",
			[]string{"X-Forwarded-For", "192.0.2.66", "X-Forwarded-For", "198.51.100.20, 172.18.0.5"},
			"198.51.100.20",
		},
		"a client on the proxies' own network": {
			"",
			[]string{"X-Forwarded-For", "192.168.1.40, 172.18.0.5"},
			"192.168.1.40",
		},
		"an IPv6 client with a port": {
			"",
			[]string{"X-Forwarded-For", "[2001:db8::7]:51234"},
			"2001:db8::7",
		},
		"the proxy named no client": {
			"Fly-Client-IP",
			[]string{"X-Forwarded-For", "192.0.2.66"},
			"172.19.0.2",
		},
		"the proxy's header is not an address": {
			"X-Real-IP",
			[]string{"X-Real-IP", "unknown"},
			"172.19.0.2",
		},
		"X-Forwarded-For ends in something that is not an address": {
			"",
			[]string{"X-Forwarded-For", "198.51.100.20, unknown"},
			"172.19.0.2",
		},
	} {
		if got := resolver(t, test.header).Address(request("172.19.0.2:41000", test.headers...)); got != test.want {
			t.Errorf("%s: Address() = %q, want %q", name, got, test.want)
		}
	}
}

func TestANilResolverReadsXForwardedFor(t *testing.T) {
	var r *Resolver
	if got := r.Address(request("172.19.0.2:41000", "X-Forwarded-For", "198.51.100.20")); got != "198.51.100.20" {
		t.Fatalf("Address() = %q, want 198.51.100.20", got)
	}
	if r.Header() != "X-Forwarded-For" {
		t.Fatalf("Header() = %q", r.Header())
	}
	if r.SentByOwnService(request("172.19.0.2:41000", "X-Forwarded-For", "198.51.100.20")) {
		t.Fatal("a resolver with no networks took a request for an own service's")
	}
}

func TestNetworkCountsAnIPv6ClientByItsSlash64(t *testing.T) {
	r := resolver(t, "Fly-Client-IP")
	for address, want := range map[string]string{
		"198.51.100.20":          "198.51.100.20",
		"::ffff:198.51.100.20":   "198.51.100.20",
		"2001:db8:7:1::1":        "2001:db8:7:1::/64",
		"2001:db8:7:1:ffff::9":   "2001:db8:7:1::/64",
		"2001:db8:7:2::1":        "2001:db8:7:2::/64",
		"not an address at all!": "172.19.0.2",
	} {
		if got := r.Network(request("172.19.0.2:41000", "Fly-Client-IP", address)); got != want {
			t.Errorf("Network(%s) = %q, want %q", address, got, want)
		}
	}
}

func TestSentByThisHostIsALoopbackPeerThatNamesNoClient(t *testing.T) {
	r := resolver(t, "Fly-Client-IP")
	for name, test := range map[string]struct {
		remoteAddr string
		header     string
		want       bool
	}{
		"the frontend runtime fetching what it renders":      {"127.0.0.1:51000", "", true},
		"the same over IPv6":                                 {"[::1]:51000", "", true},
		"a proxy on this host forwarding a client's request": {"127.0.0.1:51000", "X-Forwarded-For", false},
		"the same, in the header this deployment reads":      {"127.0.0.1:51000", "Fly-Client-IP", false},
		"the same, in a header it does not read":             {"127.0.0.1:51000", "X-Real-IP", false},
		"the Fly proxy":                                      {"172.19.0.2:51000", "Fly-Client-IP", false},
		"a private peer that names no client":                {"172.19.0.2:51000", "", false},
		"a public client":                                    {"203.0.113.10:51000", "", false},
	} {
		req := request(test.remoteAddr)
		if test.header != "" {
			req.Header.Set(test.header, "198.51.100.20")
		}
		if got := r.SentByThisHost(req); got != test.want {
			t.Errorf("%s: SentByThisHost() = %t, want %t", name, got, test.want)
		}
	}

	// A header that names no usable address still came from a proxy.
	req := request("127.0.0.1:51000")
	req.Header.Set("X-Real-IP", "")
	if r.SentByThisHost(req) {
		t.Error("a loopback request with an empty X-Real-IP header was taken for this host's own")
	}
}

// The deployment's own services are known by the networks they send from,
// and a client cannot claim one of them.
func TestSentByOwnServiceIsARequestFromAConfiguredNetwork(t *testing.T) {
	r := resolver(t, "Fly-Client-IP", "198.51.100.20", " 2001:db8:aa::/48 ", "")
	for name, test := range map[string]struct {
		req  *http.Request
		want bool
	}{
		"the wallet, through the proxy":                       {request("172.19.0.2:41000", "Fly-Client-IP", "198.51.100.20"), true},
		"a service in the IPv6 network":                       {request("172.19.0.2:41000", "Fly-Client-IP", "2001:db8:aa:1::5"), true},
		"another client":                                      {request("172.19.0.2:41000", "Fly-Client-IP", "198.51.100.21"), false},
		"a client that writes the address in X-Forwarded-For": {request("172.19.0.2:41000", "Fly-Client-IP", "203.0.113.9", "X-Forwarded-For", "198.51.100.20"), false},
		"a client that connects directly and claims it":       {request("203.0.113.9:443", "Fly-Client-IP", "198.51.100.20"), false},
	} {
		if got := r.SentByOwnService(test.req); got != test.want {
			t.Errorf("%s: SentByOwnService() = %t, want %t", name, got, test.want)
		}
	}
}

func TestNewResolverRefusesANetworkItCannotRead(t *testing.T) {
	for _, value := range []string{"198.51.100", "wallet.example", "198.51.100.20/33"} {
		if _, err := NewResolver("", []string{value}); err == nil {
			t.Errorf("NewResolver accepted the network %q", value)
		}
	}
}

func TestTheHeaderIsNamedInAnyCase(t *testing.T) {
	r := resolver(t, " fly-client-ip ")
	if got := r.Address(request("172.19.0.2:41000", "Fly-Client-IP", "198.51.100.20")); got != "198.51.100.20" {
		t.Fatalf("Address() = %q, want 198.51.100.20", got)
	}
	r = resolver(t, "x-forwarded-for")
	if got := r.Address(request("172.19.0.2:41000", "X-Forwarded-For", "192.0.2.66, 198.51.100.20")); got != "198.51.100.20" {
		t.Fatalf("Address() = %q, want the rightmost address 198.51.100.20", got)
	}
	if got := resolver(t, "Fly-Client-IP").Header(); got != "Fly-Client-IP" {
		t.Fatalf("Header() = %q, want it as the deployment wrote it", got)
	}
}
