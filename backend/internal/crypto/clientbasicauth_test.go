package crypto

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// RFC 6749 Section 2.3.1: "The client identifier is encoded using the
// "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
// the encoded value is used as the username; the client password is encoded
// using the same algorithm and used as the password."
func TestClientBasicAuthFormEncodesBothCredentials(t *testing.T) {
	// The value of the Appendix B example: SPACE, PERCENT SIGN, AMPERSAND,
	// PLUS SIGN, POUND SIGN and EURO SIGN, "represented in the payload as:
	// +%25%26%2B%C2%A3%E2%82%AC".
	const appendixB = " %&+£€"
	const appendixBEncoded = "+%25%26%2B%C2%A3%E2%82%AC"

	request, err := http.NewRequest(http.MethodPost, "https://as.example/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	SetClientBasicAuth(request, "client:id", appendixB)

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(request.Header.Get("Authorization"), "Basic "))
	if err != nil {
		t.Fatal(err)
	}
	// The colon in the identifier is escaped, so the first colon of the
	// user-pass is the separator (RFC 7617 Section 2).
	if got, want := string(raw), "client%3Aid:"+appendixBEncoded; got != want {
		t.Fatalf("user-pass = %q, want %q", got, want)
	}

	clientID, clientSecret, ok := ClientBasicAuth(request)
	if !ok || clientID != "client:id" || clientSecret != appendixB {
		t.Fatalf("ClientBasicAuth = %q, %q, %t", clientID, clientSecret, ok)
	}
}

// The example of RFC 6749 Section 2.3.1 has credentials the encoding leaves
// as they are.
func TestClientBasicAuthReadsTheRFCExample(t *testing.T) {
	request, err := http.NewRequest(http.MethodPost, "https://as.example/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Basic czZCaGRSa3F0Mzo3RmpmcDBaQnIxS3REUmJuZlZkbUl3")
	clientID, clientSecret, ok := ClientBasicAuth(request)
	if !ok || clientID != "s6BhdRkqt3" || clientSecret != "7Fjfp0ZBr1KtDRbnfVdmIw" {
		t.Fatalf("ClientBasicAuth = %q, %q, %t", clientID, clientSecret, ok)
	}

	again, err := http.NewRequest(http.MethodPost, "https://as.example/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	SetClientBasicAuth(again, clientID, clientSecret)
	if again.Header.Get("Authorization") != request.Header.Get("Authorization") {
		t.Fatalf("Authorization = %q, want the RFC example", again.Header.Get("Authorization"))
	}
}

func TestClientBasicAuthRefusesCredentialsThatAreNotFormEncoded(t *testing.T) {
	for name, configure := range map[string]func(*http.Request){
		"no Authorization header": func(*http.Request) {},
		"another scheme":          func(r *http.Request) { r.Header.Set("Authorization", "Bearer token") },
	} {
		request, _ := http.NewRequest(http.MethodPost, "https://as.example/token", nil)
		configure(request)
		if _, _, ok := ClientBasicAuth(request); ok {
			t.Errorf("%s: reported Basic credentials", name)
		}
	}

	// A raw "%" that starts no escape is not form-encoded. The attempt is
	// reported, with nothing a client could match.
	request, _ := http.NewRequest(http.MethodPost, "https://as.example/token", nil)
	request.SetBasicAuth("client", "100%secret")
	clientID, clientSecret, ok := ClientBasicAuth(request)
	if !ok || clientID != "" || clientSecret != "" {
		t.Fatalf("ClientBasicAuth = %q, %q, %t, want an attempt with empty credentials", clientID, clientSecret, ok)
	}
}
