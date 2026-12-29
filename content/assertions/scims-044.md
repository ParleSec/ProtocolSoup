---
id: scims-044
name: An x509Certificates value is base64 encoded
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
    sections: ["4.1.2"]
assertion_text: >-
  Each value contains exactly one DER-encoded X.509 certificate (see Section 4
  of [RFC5280]), which MUST be base64 encoded per Section 4 of [RFC4648].
summary: A value of x509Certificates is one DER-encoded certificate in base64, without PEM labels and not in the URL-safe alphabet.
aliases:
  - x509Certificates
  - DER base64 certificate
  - PEM certificate in SCIM
  - invalidValue
---
## What this requires

RFC 7643 Section 4.1.2 says of `x509Certificates`: "Each value contains exactly one DER-encoded X.509 certificate (see Section 4 of [RFC5280]), which MUST be base64 encoded per Section 4 of [RFC4648]."

A client takes the DER octets of the certificate, encodes them with the standard base64 alphabet and sends the result as the `value`. The `BEGIN CERTIFICATE` and `END CERTIFICATE` lines of a PEM file are not part of it. Neither is the URL-safe alphabet, which RFC 4648 defines in its Section 5 and not in Section 4. The line breaks inside a PEM file have to go too: Section 3.3 of RFC 4648 has a decoder reject characters outside the alphabet unless the specification that refers to it says otherwise, and RFC 7643 does not. Padding is the client's choice, because Section 2.3.6 of RFC 7643 says of binary values: "Unless otherwise specified in the attribute definition, trailing padding characters MAY be omitted ("=")." A value that is not a certificate in this form is not compatible with the attribute, and is refused with 400 and the `scimType` `invalidValue`.

## Why it exists

JSON has no type for binary data, so both sides have to agree on how octets become a string. Certificates make this harder, because several text forms are in common use: PEM with labels, bare base64, base64url and hexadecimal. A consumer that decodes the wrong form gets either an error or different octets. A fingerprint computed over different octets matches nothing, and the certificate cannot be used to recognize the User. One encoding, checked when the value arrives, means that every later reader can decode it without guessing.

## What non-compliance looks like

A client copies a PEM file into the `value`, labels included. The service provider treats the attribute as an ordinary string, answers 201 and stores it. Months later an application reads the User, base64-decodes the value and fails on the first hyphen. The same happens with a base64url value, except that it decodes without error whenever the certificate happens to produce neither of the two characters that differ.

## How ProtocolSoup tests it

`checkCertificate` in `values.go` refuses a value that has a line break with 400 `invalidValue`. It decodes any other value with the standard base64 alphabet, first with padding and then without, and refuses it in the same way if neither works. It then parses the octets with `x509.ParseCertificate` and refuses what does not parse. The value itself is stored as sent. `checkUserValues` applies the check to a User sent with POST or PUT and to the result of a PATCH.

`TestCertificateValueIsOneBase64Certificate` makes a certificate and sends nine values that break the rule. They are text that is not base64, a value in the URL-safe alphabet, base64 of plain text, base64 of two certificates, a certificate between PEM labels, a truncated certificate, a single zero octet, and the base64 of the certificate broken once by a carriage return and line feed and once by a line feed alone. Each is answered 400 `invalidValue`. The certificate in base64, once padded and once unpadded, is answered 201, and the value comes back exactly as sent.

The captured passing exchange is `certificate-in-base64`. The conformance client creates a User with POST whose `x509Certificates` value is one DER-encoded certificate, made for the capture, in base64. The service provider answers 201 and returns the value as it was sent. The captured failing exchange is `certificate-not-base64`. The client sends a POST to `/Users` whose value is the PEM label of a certificate, which is not base64, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request is not recorded and the access token is revoked afterwards.
