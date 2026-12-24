package ratelimit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
)

// proxy is the private address a deployment's proxy connects from.
const proxy = "172.19.0.2:41000"

// reading returns a limiter of 100 requests a minute for a deployment whose
// proxy writes the client's address in header, and whose own services send
// from ownNetworks.
func reading(t *testing.T, header string, ownNetworks ...string) *Limiter {
	t.Helper()
	clients, err := clientaddr.NewResolver(header, ownNetworks)
	if err != nil {
		t.Fatal(err)
	}
	return New(100, time.Minute, clients)
}

// limited sends one request through limiter and returns the response.
func limited(limiter *Limiter, remoteAddr string, headers ...string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, "https://example.test/api/protocols", nil)
	request.RemoteAddr = remoteAddr
	for i := 0; i+1 < len(headers); i += 2 {
		request.Header.Add(headers[i], headers[i+1])
	}
	recorder := httptest.NewRecorder()
	limiter.Limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recorder, request)
	return recorder
}

// spend sends limiter n requests and reports how many it admitted.
func spend(limiter *Limiter, n int, remoteAddr string, headers ...string) int {
	admitted := 0
	for i := 0; i < n; i++ {
		if limited(limiter, remoteAddr, headers...).Code == http.StatusOK {
			admitted++
		}
	}
	return admitted
}

// A single IPv6 subscriber is routinely given a whole /64, so changing address
// inside it must not start a new allowance.
func TestAnIPv6ClientIsCountedByItsNetwork(t *testing.T) {
	limiter := reading(t, "Fly-Client-IP")
	for i := 0; i < 100; i++ {
		address := fmt.Sprintf("2001:db8:7:1::%x", i+1)
		if got := limited(limiter, proxy, "Fly-Client-IP", address).Code; got != http.StatusOK {
			t.Fatalf("request %d from %s = %d, want 200", i+1, address, got)
		}
	}
	if got := limited(limiter, proxy, "Fly-Client-IP", "2001:db8:7:1:ffff::1").Code; got != http.StatusTooManyRequests {
		t.Fatalf("request 101 from another address in the same /64 = %d, want 429", got)
	}
	if got := limited(limiter, proxy, "Fly-Client-IP", "2001:db8:7:2::1").Code; got != http.StatusOK {
		t.Fatalf("a client in the next /64 = %d, want 200", got)
	}
	if got := limited(limiter, proxy, "Fly-Client-IP", "198.51.100.20").Code; got != http.StatusOK {
		t.Fatalf("an IPv4 client = %d, want 200", got)
	}
}

// Every request reaches the service from its proxy's address. Counting under
// that address would give all clients one allowance between them.
func TestClientsAreNotCountedUnderTheirProxy(t *testing.T) {
	for name, header := range map[string]string{
		"the Fly proxy":                 "Fly-Client-IP",
		"nginx, by X-Real-IP":           "X-Real-IP",
		"nginx, the gateway or Next.js": "",
	} {
		limiter := reading(t, header)
		written := header
		if written == "" {
			written = "X-Forwarded-For"
		}
		for i := 0; i < 300; i++ {
			address := fmt.Sprintf("198.51.%d.%d", 100+i/250, 1+i%250)
			if i%2 == 1 {
				address = fmt.Sprintf("2001:db8:%x::1", i+1)
			}
			if got := limited(limiter, proxy, written, address).Code; got != http.StatusOK {
				t.Fatalf("behind %s, client %d (%s) = %d, want 200", name, i+1, address, got)
			}
		}
	}
}

// A proxy passes on the headers a client sends beside the one it writes. A
// client must not be able to use them to start a new allowance, or to spend
// another client's.
func TestAClientCannotChooseTheAddressItIsCountedUnder(t *testing.T) {
	const victim = "198.51.100.77"

	// Behind Fly, the proxy writes Fly-Client-IP; X-Forwarded-For is the client's to write.
	limiter := reading(t, "Fly-Client-IP")
	admitted := 0
	for i := 0; i < 300; i++ {
		forged := fmt.Sprintf("192.0.2.%d", 1+i%250)
		if i%2 == 0 {
			forged = victim
		}
		if limited(limiter, proxy, "Fly-Client-IP", "203.0.113.9", "X-Forwarded-For", forged, "X-Real-IP", forged).Code == http.StatusOK {
			admitted++
		}
	}
	if admitted != 100 {
		t.Fatalf("behind Fly, a client that forged X-Forwarded-For was admitted %d times, want 100", admitted)
	}
	if got := limited(limiter, proxy, "Fly-Client-IP", victim).Code; got != http.StatusOK {
		t.Fatalf("behind Fly, the client whose address was forged = %d, want 200", got)
	}

	// Behind nginx, the client's X-Forwarded-For and Fly-Client-IP arrive with nginx's entry appended.
	limiter = reading(t, "")
	admitted = 0
	for i := 0; i < 300; i++ {
		forged := fmt.Sprintf("192.0.2.%d", 1+i%250)
		if i%2 == 0 {
			forged = victim
		}
		if limited(limiter, proxy, "Fly-Client-IP", forged, "X-Forwarded-For", forged+", 203.0.113.9").Code == http.StatusOK {
			admitted++
		}
	}
	if admitted != 100 {
		t.Fatalf("behind nginx, a client that forged X-Forwarded-For was admitted %d times, want 100", admitted)
	}
	if got := limited(limiter, proxy, "X-Forwarded-For", victim).Code; got != http.StatusOK {
		t.Fatalf("behind nginx, the client whose address was forged = %d, want 200", got)
	}

	// A client that connects directly is counted under its own address whatever it sends.
	limiter = reading(t, "")
	if got := spend(limiter, 300, "203.0.113.9:51000", "X-Forwarded-For", victim); got != 100 {
		t.Fatalf("a direct client that forged X-Forwarded-For was admitted %d times, want 100", got)
	}
}

// The frontend runtime fetches what it renders from this service over
// loopback. Those requests are the host's own: they are not counted, so page
// traffic cannot spend an allowance and stop pages rendering.
func TestWhatThisHostAsksOfItselfIsNotCounted(t *testing.T) {
	limiter := reading(t, "Fly-Client-IP")
	if got := spend(limiter, 1000, "127.0.0.1:52000"); got != 1000 {
		t.Fatalf("this host's own requests admitted = %d of 1000", got)
	}
	if len(limiter.requests) != 0 {
		t.Fatalf("this host's own requests were recorded: %d networks", len(limiter.requests))
	}

	// A client's request that a proxy on this host forwards is that client's.
	forwarding := reading(t, "")
	if got := spend(forwarding, 101, "127.0.0.1:52000", "X-Forwarded-For", "203.0.113.7"); got != 100 {
		t.Fatalf("requests forwarded over loopback for one client admitted = %d of 101, want 100", got)
	}

	// A client named as the loopback address spends only that name's
	// allowance, which this host's own requests do not draw on.
	if got := spend(forwarding, 102, proxy, "X-Forwarded-For", "127.0.0.1"); got != 100 {
		t.Fatalf("requests for a client named 127.0.0.1 admitted = %d of 102, want 100", got)
	}
	if got := limited(forwarding, "127.0.0.1:52000").Code; got != http.StatusOK {
		t.Fatalf("this host's own request after that = %d, want 200", got)
	}
}

// The hosted wallet runs issuance for every one of its users from one address.
// Named as one of the deployment's own, it is not held to one client's
// allowance; nobody else can claim its address.
func TestTheDeploymentsOwnServicesAreNotCounted(t *testing.T) {
	limiter := reading(t, "Fly-Client-IP", "198.51.100.20", "2001:db8:aa::/48")
	if got := spend(limiter, 1000, proxy, "Fly-Client-IP", "198.51.100.20"); got != 1000 {
		t.Fatalf("the wallet's requests admitted = %d of 1000", got)
	}
	if got := spend(limiter, 1000, proxy, "Fly-Client-IP", "2001:db8:aa:3::9"); got != 1000 {
		t.Fatalf("requests from the own IPv6 network admitted = %d of 1000", got)
	}
	if len(limiter.requests) != 0 {
		t.Fatalf("own services' requests were recorded: %d networks", len(limiter.requests))
	}
	if got := spend(limiter, 300, proxy, "Fly-Client-IP", "203.0.113.9", "X-Forwarded-For", "198.51.100.20"); got != 100 {
		t.Fatalf("a client that wrote the wallet's address in X-Forwarded-For was admitted %d times, want 100", got)
	}
	if got := spend(limiter, 300, "203.0.113.50:51000", "Fly-Client-IP", "198.51.100.20"); got != 100 {
		t.Fatalf("a direct client that claimed the wallet's address was admitted %d times, want 100", got)
	}
	if got := spend(limiter, 101, proxy, "Fly-Client-IP", "198.51.100.21"); got != 100 {
		t.Fatalf("the address next to the wallet's was admitted %d of 101 times, want 100", got)
	}
}

// RFC 6585 Section 4: the 429 response explains the condition and carries
// Retry-After. The wait it names is the wait after which a request is admitted.
func TestTheRefusalSaysWhenToRetry(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	clients, _ := clientaddr.NewResolver("Fly-Client-IP", nil)
	limiter := New(2, time.Minute, clients)
	limiter.now = func() time.Time { return now }
	client := []string{"Fly-Client-IP", "198.51.100.20"}

	limited(limiter, proxy, client...)
	now = now.Add(10 * time.Second)
	limited(limiter, proxy, client...)
	now = now.Add(10*time.Second + 300*time.Millisecond)

	refused := limited(limiter, proxy, client...)
	if refused.Code != http.StatusTooManyRequests {
		t.Fatalf("third request = %d, want 429", refused.Code)
	}
	if got := refused.Header().Get("Retry-After"); got != "40" {
		t.Fatalf("Retry-After = %q, want 40: the first request leaves the window 39.7 seconds from now", got)
	}
	if got := refused.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	for _, detail := range []string{"2 requests", "1m0s", "Retry in 40 seconds"} {
		if !strings.Contains(refused.Body.String(), detail) {
			t.Errorf("the response does not say %q: %s", detail, refused.Body.String())
		}
	}

	// A refused request is not counted, so asking again does not extend the wait.
	now = now.Add(39 * time.Second)
	if got := limited(limiter, proxy, client...); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") != "1" {
		t.Fatalf("one second early = %d Retry-After %q, want 429 and 1", got.Code, got.Header().Get("Retry-After"))
	}
	now = now.Add(time.Second)
	if got := limited(limiter, proxy, client...).Code; got != http.StatusOK {
		t.Fatalf("after the Retry-After wait = %d, want 200", got)
	}
}

// The limiter holds a network only while one of its requests is in the window,
// so the addresses it has seen do not accumulate for the life of the process.
func TestANetworkIsHeldOnlyWhileItHasARequestInTheWindow(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	limiter := reading(t, "Fly-Client-IP")
	limiter.now = func() time.Time { return now }

	for i := 0; i < 5000; i++ {
		limited(limiter, proxy, "Fly-Client-IP", fmt.Sprintf("2001:db8:%x:%x::1", i/256, i%256))
	}
	if len(limiter.requests) != 5000 {
		t.Fatalf("networks held = %d, want 5000", len(limiter.requests))
	}

	now = now.Add(time.Minute)
	limited(limiter, proxy, "Fly-Client-IP", "198.51.100.20")
	if len(limiter.requests) != 1 {
		t.Fatalf("networks held a window later = %d, want only the one that just asked", len(limiter.requests))
	}
}
