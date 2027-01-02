package vc

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"
)

// CertificateIssuer identifies the Issuer of a credential whose key came from
// the end-entity certificate of an x5c header, after that chain validated.
//
// SD-JWT VC draft 13 Section 3.5: "In this case, the Issuer of the Verifiable
// Credential is the subject of the end-entity certificate." An iss claim is a
// second statement of who the Issuer is, made by whoever holds the certificate,
// and Section 10.2 has the rules "maintain the integrity of the relationship
// between the iss value of the SD-JWT, if present, and the public keys of the
// Issuer". Draft 28 Section 2.5 spells the consequence out: "A recipient MUST
// NOT treat inputs of other mechanisms as identifying the Issuer unless its
// policy binds them to that identity, for example an iss value to the
// end-entity certificate through a Subject Alternative Name (Section 4.2.1.6 of
// [RFC5280]) or a configured mapping, and the recipient has verified that
// binding."
//
// The binding is the Subject Alternative Name of the certificate:
//
//   - A certificate with uniformResourceIdentifier names speaks for those URIs.
//     One of them has to be iss, whatever dNSName entries stand beside them.
//   - A certificate with only dNSName names speaks for those hosts. One of them
//     has to match the host of iss, which has to be an https URL.
//   - A certificate with neither says nothing about iss. The Issuer is its
//     subject and bound is false, so the caller must not report iss as the
//     Issuer.
//
// A certificate that names something other than iss is an error: its holder
// signed a credential in another Issuer's name.
func CertificateIssuer(iss string, leaf *x509.Certificate) (issuer string, bound bool, err error) {
	if leaf == nil {
		return "", false, fmt.Errorf("issuer certificate is required")
	}
	subject := leaf.Subject.String()
	if iss == "" {
		return subject, false, nil
	}
	if len(leaf.URIs) > 0 {
		names := make([]string, 0, len(leaf.URIs))
		for _, name := range leaf.URIs {
			if name.String() == iss {
				return iss, true, nil
			}
			names = append(names, name.String())
		}
		return "", false, fmt.Errorf("iss %q is not a name of the issuer certificate, which names %s", iss, strings.Join(names, ", "))
	}
	if len(leaf.DNSNames) > 0 {
		parsed, parseErr := url.Parse(iss)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
			return "", false, fmt.Errorf("iss %q is not an https URL, so it cannot match the issuer certificate, which names only hosts", iss)
		}
		if verifyErr := leaf.VerifyHostname(parsed.Hostname()); verifyErr != nil {
			return "", false, fmt.Errorf("iss %q is not a name of the issuer certificate: %w", iss, verifyErr)
		}
		return iss, true, nil
	}
	return subject, false, nil
}
