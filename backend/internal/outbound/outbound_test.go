package outbound

import (
	"context"
	"errors"
	"net"
	"testing"
)

// A URL the service was given is requested only at a public address.
func TestOnlyPublicAddressesPass(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.8.8.8", "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fd00::1", "fdaa::3", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
		"64:ff9b::a00:1", "2001:db8::1",
	}
	for _, address := range blocked {
		if !IsBlockedAddress(net.ParseIP(address)) {
			t.Errorf("%s must be refused", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsBlockedAddress(net.ParseIP(address)) {
			t.Errorf("%s is a public address and must be allowed", address)
		}
	}
	if !IsBlockedAddress(nil) {
		t.Error("an address that cannot be parsed must be refused")
	}
}

// answers is a resolver that gives each lookup the next of its answers and
// repeats the last one.
func answers(sets ...[]string) func(context.Context, string) ([]net.IPAddr, error) {
	lookups := 0
	return func(context.Context, string) ([]net.IPAddr, error) {
		set := sets[min(lookups, len(sets)-1)]
		lookups++
		addresses := make([]net.IPAddr, 0, len(set))
		for _, address := range set {
			addresses = append(addresses, net.IPAddr{IP: net.ParseIP(address)})
		}
		return addresses, nil
	}
}

// recordingDial records the addresses it is asked to connect to and connects
// to none of them.
func recordingDial(dialled *[]string) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, _, address string) (net.Conn, error) {
		*dialled = append(*dialled, address)
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
}

// The address that is checked is the address that is connected to: a name
// that resolves to a public address when it is first looked up and to a
// loopback address when the connection is made is not connected to.
func TestDialRefusesANameThatResolvesDifferentlyWhenItConnects(t *testing.T) {
	var dialled []string
	guard := Guard{
		Lookup: answers([]string{"8.8.8.8"}, []string{"127.0.0.1"}),
		Dial:   recordingDial(&dialled),
	}

	if err := guard.RejectBlockedHost(t.Context(), "scim.example.com"); err != nil {
		t.Fatalf("the first lookup is of a public address: %v", err)
	}
	if _, err := guard.DialContext(t.Context(), "tcp", "scim.example.com:443"); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("DialContext: err = %v, want the blocked address error", err)
	}
	if len(dialled) != 0 {
		t.Errorf("connected to %v, want no connection", dialled)
	}
}

func TestDialConnectsOnlyToThePublicAddressesOfAHost(t *testing.T) {
	var dialled []string
	guard := Guard{
		Lookup: answers([]string{"10.0.0.5", "8.8.8.8", "::1"}),
		Dial:   recordingDial(&dialled),
	}

	// A host with any non-public address is refused before a request is made.
	if err := guard.RejectBlockedHost(t.Context(), "scim.example.com"); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("RejectBlockedHost: err = %v, want the blocked address error", err)
	}
	conn, err := guard.DialContext(t.Context(), "tcp", "scim.example.com:8443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if len(dialled) != 1 || dialled[0] != "8.8.8.8:8443" {
		t.Errorf("connected to %v, want only 8.8.8.8:8443", dialled)
	}

	// An address written in the URL is held to the same rule.
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "169.254.169.254:80", "[::ffff:10.0.0.5]:443"} {
		if _, err := (Guard{Dial: recordingDial(&dialled)}).DialContext(t.Context(), "tcp", address); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("DialContext(%s): err = %v, want the blocked address error", address, err)
		}
	}
	if len(dialled) != 1 {
		t.Errorf("connected to %v, want no further connection", dialled)
	}
}

func TestAHostThatDoesNotResolveIsRefused(t *testing.T) {
	failing := Guard{Lookup: func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("no such host")
	}}
	if err := failing.RejectBlockedHost(t.Context(), "missing.example.com"); err == nil {
		t.Error("RejectBlockedHost accepted a host that does not resolve")
	}
	if _, err := failing.DialContext(t.Context(), "tcp", "missing.example.com:443"); err == nil {
		t.Error("DialContext connected to a host that does not resolve")
	}
	empty := Guard{Lookup: answers(nil)}
	if err := empty.RejectBlockedHost(t.Context(), "empty.example.com"); err == nil {
		t.Error("RejectBlockedHost accepted a host with no addresses")
	}
	if _, err := empty.DialContext(t.Context(), "tcp", "empty.example.com:443"); err == nil {
		t.Error("DialContext connected to a host with no addresses")
	}
}
