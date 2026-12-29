---
id: scims-003
name: A binary attribute value is base64 encoded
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7643
    sections: ["2.3.6"]
assertion_text: >-
  The attribute value MUST be base64 encoded as specified in Section 4 of
  [RFC4648].
summary: A binary attribute value, such as a certificate in x509Certificates, is sent as a base64 string in the standard alphabet of RFC 4648 Section 4.
aliases:
  - x509Certificates
  - base64 certificate
  - binary attribute
  - invalidValue
  - DER certificate in SCIM
---
## What this requires

RFC 7643 Section 2.3.6: "The attribute value MUST be base64 encoded as specified in Section 4 of [RFC4648]."

Section 4 of RFC 4648 is the standard base64 alphabet, the one with `+` and `/`. The URL-safe alphabet is allowed only where an attribute asks for it: "In cases where a URL-safe encoding is required, the attribute definition MAY specify that base64 URL encoding be used as per Section 5 of [RFC4648]." Padding is optional by default: "Unless otherwise specified in the attribute definition, trailing padding characters MAY be omitted ("=")."

In the User schema the binary attribute is the `value` of `x509Certificates`. Its definition in Section 4.1.2 repeats the encoding and adds a rule on content: "Each value contains exactly one DER-encoded X.509 certificate (see Section 4 of [RFC5280]), which MUST be base64 encoded per Section 4 of [RFC4648]."

## Why it exists

A JSON string holds Unicode text, so arbitrary bytes need a text encoding, and both sides have to use the same one. Certificates circulate in several forms: raw DER, PEM with its header lines, base64 and base64url. A string does not say which it is. If the client picks one and the service provider assumes another, decoding fails, or yields bytes that are not the certificate. Naming one encoding makes the value decodable without negotiation.

## What non-compliance looks like

A client copies a PEM file into `x509Certificates`, header lines included, or sends base64url. A service provider that stores the string unchecked answers 201. The fault appears later, when another client reads the User and tries to decode the certificate, by which time nothing on the wire connects the failure to the request that caused it. In the other direction, a service provider that insists on padding refuses a value the RFC allows.

## How ProtocolSoup tests it

`checkUserValues` in `values.go` passes each `x509Certificates` value to `checkCertificate`. That function decodes the value as standard base64, with or without padding, and then parses the result as one X.509 certificate. A value that fails either step is refused with 400 `invalidValue`.

`TestCertificateValueIsOneBase64Certificate` makes a self-signed certificate and posts seven Users whose value is wrong: text that is not base64, base64url, base64 of bytes that are no certificate, two certificates in one value, a PEM certificate, a truncated certificate, and a value that holds no certificate data. It asserts 400 `invalidValue` for each. It then posts the certificate in base64 with padding and without, and asserts 201 and the value returned exactly as sent.

The captured passing exchange is `binary-value-in-base64`. The conformance client creates a User with POST whose `x509Certificates` value is one DER-encoded certificate, made for the capture, in base64. The service provider answers 201 and returns the value as it was sent. The captured failing exchange is `binary-value-not-base64`. The conformance client sends a POST to `/Users` whose `x509Certificates` value is text that is not base64. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
