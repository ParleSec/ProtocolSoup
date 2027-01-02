package vc

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"
)

// TestCertificateIssuer covers who the Issuer of an x5c credential is: iss when
// the certificate names it, the certificate subject when the certificate names
// nobody, and an error when the certificate names someone else.
func TestCertificateIssuer(t *testing.T) {
	const iss = "https://issuer.example/oid4vci"
	const subject = "CN=Document Signer,O=Example,C=US"
	uri := func(raw string) *url.URL {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return parsed
	}
	for _, tc := range []struct {
		name       string
		iss        string
		uris       []*url.URL
		dnsNames   []string
		wantIssuer string
		wantBound  bool
		wantErr    bool
	}{
		{name: "uri names iss", iss: iss, uris: []*url.URL{uri(iss)}, wantIssuer: iss, wantBound: true},
		{name: "one of several uris names iss", iss: iss, uris: []*url.URL{uri("https://other.example"), uri(iss)}, wantIssuer: iss, wantBound: true},
		{name: "uri names another issuer", iss: iss, uris: []*url.URL{uri("https://other.example")}, wantErr: true},
		{name: "uri names another path of the host", iss: iss, uris: []*url.URL{uri("https://issuer.example/other")}, wantErr: true},
		{name: "a shared host does not outweigh another uri", iss: iss, uris: []*url.URL{uri("https://other.example")}, dnsNames: []string{"issuer.example"}, wantErr: true},
		{name: "host names iss", iss: iss, dnsNames: []string{"issuer.example"}, wantIssuer: iss, wantBound: true},
		{name: "host names another issuer", iss: iss, dnsNames: []string{"other.example"}, wantErr: true},
		{name: "host names a parent domain", iss: iss, dnsNames: []string{"example"}, wantErr: true},
		{name: "host cannot name an http iss", iss: "http://issuer.example/oid4vci", dnsNames: []string{"issuer.example"}, wantErr: true},
		{name: "host cannot name a DID", iss: "did:web:issuer.example", dnsNames: []string{"issuer.example"}, wantErr: true},
		{name: "host in the userinfo of iss", iss: "https://issuer.example@other.example", dnsNames: []string{"issuer.example"}, wantErr: true},
		{name: "certificate names nobody", iss: iss, wantIssuer: subject},
		{name: "no iss", uris: []*url.URL{uri(iss)}, wantIssuer: subject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := &x509.Certificate{
				Subject:  pkix.Name{Country: []string{"US"}, Organization: []string{"Example"}, CommonName: "Document Signer"},
				URIs:     tc.uris,
				DNSNames: tc.dnsNames,
			}
			issuer, bound, err := CertificateIssuer(tc.iss, leaf)
			if (err != nil) != tc.wantErr {
				t.Fatalf("CertificateIssuer error = %v, want error %v", err, tc.wantErr)
			}
			if issuer != tc.wantIssuer || bound != tc.wantBound {
				t.Fatalf("CertificateIssuer = %q, %v, want %q, %v", issuer, bound, tc.wantIssuer, tc.wantBound)
			}
		})
	}
	if _, _, err := CertificateIssuer(iss, nil); err == nil {
		t.Fatal("a missing certificate names no Issuer")
	}
}
