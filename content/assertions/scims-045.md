---
id: scims-045
name: An x509Certificates value holds one certificate
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["4.1.2"]
assertion_text: >-
  A single value MUST NOT contain multiple certificates and so does not
  contain the encoding "SEQUENCE OF Certificate" in any guise.
summary: One x509Certificates value holds one certificate, so a chain or a second certificate goes in a value of its own.
aliases:
  - x509Certificates chain
  - SEQUENCE OF Certificate
  - multiple certificates
  - certificate bundle
---
## What this requires

RFC 7643 Section 4.1.2 says of `x509Certificates`: "A single value MUST NOT contain multiple certificates and so does not contain the encoding "SEQUENCE OF Certificate" in any guise."

The attribute is multi-valued, so there is a place for several certificates: one element of the array for each. What a client may not do is pack them into a single `value`, whether as DER certificates one after the other or as an ASN.1 sequence of them. The sentence before it states the same rule from the other side: "Each value contains exactly one DER-encoded X.509 certificate (see Section 4 of [RFC5280]), which MUST be base64 encoded per Section 4 of [RFC4648]." A service provider that finds more than one certificate in a value refuses it as incompatible with the attribute, with 400 and the `scimType` `invalidValue`.

## Why it exists

A certificate list for a User says which certificates belong to that User. A chain also holds the certificates of the authorities that issued them, and those belong to someone else. If a value could hold several, a reader would have to guess which one is the User's. Parsers differ here: one reads the first certificate and ignores the octets after it, another fails. Two systems could then hold the same value and see different certificates in it. With one certificate for each value, the elements can also be compared, added and removed one by one with PATCH.

## What non-compliance looks like

A client exports a certificate together with its issuer and sends both in one `value`. The service provider checks that the text is base64, answers 201 and stores it. An application that reads the first certificate works as long as the User's own certificate comes first. When another export puts the issuer first, the application associates the certificate of an authority with the User. Because both requests were answered with success, nothing on the wire points to the fault.

## How ProtocolSoup tests it

`checkCertificate` in `values.go` decodes the base64 value and passes the octets to `x509.ParseCertificate`. That function parses one certificate and returns an error for input that continues after it, so a second certificate in the value leads to 400 `invalidValue`. The check runs for a User sent with POST or PUT and for the result of a PATCH.

`TestCertificateValueIsOneBase64Certificate` joins the DER octets of a certificate to a second copy of themselves, encodes the result as one base64 value, sends it in a POST to `/scim/v2/Users`, and asserts 400 `invalidValue`. It asserts the same for six other values that are not one base64-encoded certificate. The same certificate alone is answered 201, with one `x509Certificates` value returned as sent.

The captured passing exchange is `one-certificate-in-a-value`. The conformance client creates a User with POST whose `x509Certificates` value is one DER-encoded certificate, made for the capture, in base64. The service provider answers 201 and returns the value as it was sent. The captured failing exchange is `two-certificates-in-a-value`. The client sends a POST to `/Users` whose value is the base64 of two DER-encoded certificates, one after the other, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request is not recorded and the access token is revoked afterwards.
