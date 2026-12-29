---
id: scims-039
name: A phone number is canonicalized to the RFC 3966 format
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7643
    sections: ["4.1.2"]
assertion_text: >-
  Service providers SHOULD canonicalize the value according to [RFC3966]
  format, when appropriate.
summary: A service provider rewrites an international phone number as an RFC 3966 tel URI and leaves a number it cannot complete as the client sent it.
aliases:
  - phoneNumbers
  - tel URI
  - RFC 3966
  - phone number canonicalization
---
## What this requires

RFC 7643 Section 4.1.2 says of `phoneNumbers`: "Service providers SHOULD canonicalize the value according to [RFC3966] format, when appropriate." The sentence before it gives the form and an example: "The value SHOULD be specified according to the format defined in [RFC3966], e.g., 'tel:+1-201-555-0123'."

A service provider that receives a phone number in another notation turns it into a `tel` URI where it can. The text leaves "when appropriate" to the implementer. This service provider reads it as follows. A global number, one that begins with `+`, means the same thing everywhere and is written as a `tel` URI. A local number needs a phone-context to complete it, and the value carries none, so it stays as the client sent it. The section also offers a second place for the result: "The "display" sub-attribute MAY be used to return the canonicalized representation of the phone number value."

## Why it exists

People write one phone number many ways: with spaces, hyphens, brackets, or with and without the `tel:` prefix. Provisioning clients pass on whatever the source directory holds. Without a common form, two clients that write the same number store two different strings, and a filter or a comparison on `phoneNumbers.value` misses one of them. The limit in the sentence matters as much as the rule. A service provider that guessed a country code for a local number would replace an incomplete value with a wrong one.

## What non-compliance looks like

A client creates a User with the phone number `+1 201 555 0123`, and the service provider returns it unchanged. A second client looks for the User with a filter on `tel:+1-201-555-0123` and gets no match, so it treats the number as missing and adds it again. The opposite fault is a service provider that puts `tel:` in front of every value, including `555 0100`. The result has the scheme of a `tel` URI and still names no number that a reader elsewhere can dial.

## How ProtocolSoup tests it

`canonicalizePhoneNumbers` in `values.go` does the work, called from `checkUserValues` for a User a client sent with POST or PUT and for the result of a PATCH. It takes a value that begins with `+`, with or without `tel:` before it, and requires the rest to be digits and visual separators. It then writes `tel:` and the number, with a hyphen where the value had spaces. Any other value is left alone, including one with parameters.

`TestPhoneNumbersAndIMsAreCanonicalized` creates a User with four phone numbers and asserts what comes back. `+1 201 555 0123` is returned as `tel:+1-201-555-0123`. `tel:+1-201-555-0199` is already in the format and is unchanged. The local number `555 0100` and the number with a parameter, `+44 20 7946 0000;ext=12`, are both returned as sent.

The captured passing exchange is `phone-number-as-a-tel-uri`. The conformance client creates a User with POST. The body has a phone number in international form, written with spaces, and the User the service provider returns has it as a `tel` URI. The token request and the clean-up are not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider accepts or does, so no request a client sends is refused under it.
