package scim

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// useOutboundGuard replaces the resolver and dialer of the outbound client
// for one test.
func useOutboundGuard(t *testing.T, guard outbound.Guard) {
	t.Helper()
	previous := outboundGuard
	outboundGuard = guard
	t.Cleanup(func() { outboundGuard = previous })
}

// In production the address that is checked is the address that is connected
// to. A target whose name resolves to a public address when the request
// arrives and to a loopback address when the client connects is not
// connected to, on either lab endpoint.
func TestProductionTargetThatResolvesToLoopbackWhenItConnectsIsNotConnectedTo(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	connections := &atomic.Int32{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	target := "https://scim.example.com:" + port + "/scim/v2"

	user := NewUser()
	user.UserName = "erin@example.com"
	provision, err := json.Marshal(map[string]interface{}{"targetUrl": target, "authToken": "remote-secret", "user": user})
	if err != nil {
		t.Fatal(err)
	}
	endpoints := []struct {
		path    string
		body    string
		handler func(*Plugin) http.HandlerFunc
	}{
		{"/scim/client/sync", fmt.Sprintf(`{"targetUrl":%q,"authToken":"remote-secret"}`, target), func(p *Plugin) http.HandlerFunc { return p.handleClientSync }},
		{"/scim/client/provision", string(provision), func(p *Plugin) http.HandlerFunc { return p.handleClientProvision }},
	}
	for _, endpoint := range endpoints {
		lookups := 0
		useOutboundGuard(t, outbound.Guard{
			Lookup: func(context.Context, string) ([]net.IPAddr, error) {
				lookups++
				if lookups == 1 {
					return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
				}
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			},
		})
		p := NewPlugin()
		p.SetConfig(plugin.PluginConfig{Environment: "production"})

		recorder := httptest.NewRecorder()
		endpoint.handler(p)(recorder, httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(endpoint.body)))

		if lookups != 2 {
			t.Errorf("%s: the host was resolved %d times, want once for the target and once to connect", endpoint.path, lookups)
		}
		if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), outbound.ErrBlockedAddress.Error()) {
			t.Errorf("%s: status = %d, body = %s, want 502 naming the refused address", endpoint.path, recorder.Code, recorder.Body.String())
		}
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("the loopback listener accepted %d connections, want none", got)
	}
}

// publicTarget is an https SCIM target that stands at a public address. Its
// client resolves example.com to 8.8.8.8 and internal.example.com to
// 10.0.0.5, and every connection the address rule lets through is recorded
// and then made to the test server, whatever address it was for.
type publicTarget struct {
	server  *httptest.Server
	mu      sync.Mutex
	dialled []string
}

func newPublicTarget(t *testing.T, handler http.HandlerFunc) *publicTarget {
	t.Helper()
	target := &publicTarget{server: httptest.NewTLSServer(handler)}
	t.Cleanup(target.server.Close)
	useOutboundGuard(t, outbound.Guard{
		Lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "example.com":
				return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
			case "internal.example.com":
				return []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}, nil
			}
			if ip := net.ParseIP(host); ip != nil {
				return []net.IPAddr{{IP: ip}}, nil
			}
			return nil, errors.New("no such host")
		},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			target.mu.Lock()
			target.dialled = append(target.dialled, address)
			target.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, target.server.Listener.Addr().String())
		},
	})
	return target
}

// client returns a production client for the target that trusts the test
// server's certificate, which names example.com.
func (target *publicTarget) client(t *testing.T) *Client {
	t.Helper()
	client := NewClient("https://example.com/scim/v2", "remote-secret", true)
	t.Cleanup(client.Close)
	roots := x509.NewCertPool()
	roots.AddCert(target.server.Certificate())
	client.httpClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	return client
}

// forget clears the record of connections.
func (target *publicTarget) forget() {
	target.mu.Lock()
	defer target.mu.Unlock()
	target.dialled = nil
}

func (target *publicTarget) connections() []string {
	target.mu.Lock()
	defer target.mu.Unlock()
	return slices.Clone(target.dialled)
}

// In production a redirect is held to the rule the target is held to. A
// public target that redirects to a private, loopback or link-local address,
// by address or by name, is not followed there, and neither is a redirect
// that leaves https or carries credentials.
func TestProductionClientDoesNotFollowARedirectToANonPublicAddress(t *testing.T) {
	var location atomic.Value
	followed := &atomic.Int32{}
	target := newPublicTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/scim/v2/ServiceProviderConfig" {
			followed.Add(1)
			w.Header().Set("Content-Type", ContentTypeSCIM)
			_ = json.NewEncoder(w).Encode(GetServiceProviderConfig("https://example.com/scim/v2"))
			return
		}
		w.Header().Set("Location", location.Load().(string))
		w.WriteHeader(http.StatusTemporaryRedirect)
	})

	blocked := []string{
		"https://10.0.0.5/internal",
		"https://internal.example.com/internal",
		"https://" + target.server.Listener.Addr().String() + "/internal",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]:8443/internal",
	}
	for _, to := range blocked {
		location.Store(to)
		target.forget()
		_, err := target.client(t).GetServiceProviderConfig(t.Context())
		if !errors.Is(err, outbound.ErrBlockedAddress) {
			t.Errorf("redirect to %s: err = %v, want the blocked address error", to, err)
		}
		if got := target.connections(); !slices.Equal(got, []string{"8.8.8.8:443"}) {
			t.Errorf("redirect to %s: connected to %v, want only the target at 8.8.8.8:443", to, got)
		}
	}

	for _, to := range []string{
		"http://example.com/moved",
		"https://provisioner:made-up@example.com/moved",
	} {
		location.Store(to)
		target.forget()
		if _, err := target.client(t).GetServiceProviderConfig(t.Context()); err == nil {
			t.Errorf("redirect to %s was followed", to)
		}
		if got := target.connections(); !slices.Equal(got, []string{"8.8.8.8:443"}) {
			t.Errorf("redirect to %s: connected to %v, want only the target at 8.8.8.8:443", to, got)
		}
	}
	if got := followed.Load(); got != 0 {
		t.Errorf("%d requests reached a redirect location, want none", got)
	}
}

// RFC 7644 Section 3.12 directs a client that receives 307 to repeat the
// request at the location identified. In production the client does so when
// the location is an https URL at a public address.
func TestProductionClientRepeatsTheRequestAtAPublicRedirectLocation(t *testing.T) {
	var received User
	target := newPublicTarget(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/scim/v2/Users":
			w.Header().Set("Location", "https://example.com:8443/tenant/scim/v2/Users")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case r.Method == http.MethodPost && r.URL.Path == "/tenant/scim/v2/Users":
			if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
				t.Errorf("decode the repeated request: %v", err)
			}
			created := received
			created.ID = "remote-1"
			w.Header().Set("Content-Type", ContentTypeSCIM)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(created)
		default:
			http.NotFound(w, r)
		}
	})

	user := NewUser()
	user.UserName = "frank@example.com"
	created, err := target.client(t).CreateUser(t.Context(), user)
	if err != nil {
		t.Fatalf("create through a redirect: %v", err)
	}
	if created.ID != "remote-1" || received.UserName != "frank@example.com" {
		t.Errorf("created id = %q, repeated userName = %q", created.ID, received.UserName)
	}
	if got := target.connections(); !slices.Equal(got, []string{"8.8.8.8:443", "8.8.8.8:8443"}) {
		t.Errorf("connected to %v, want the target and then the location", got)
	}
}
