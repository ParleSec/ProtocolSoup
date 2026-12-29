---
id: scims-010
name: Returned multi-valued attribute values are canonicalized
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
    sections: ["2.4"]
assertion_text: >-
  When returning multi-valued attributes, service providers SHOULD
  canonicalize the value returned (e.g., by returning a value for the
  sub-attribute "type", such as "home" or "work") when appropriate (e.g., for
  email addresses and URLs).
summary: A service provider returns multi-valued attribute values such as emails and phone numbers in a canonical form where one exists.
aliases:
  - canonicalize email domain
  - tel URI
  - phoneNumbers format
  - RFC 3966 phone number
  - canonical values
---
## What this requires

RFC 7643 Section 2.4: "When returning multi-valued attributes, service providers SHOULD canonicalize the value returned (e.g., by returning a value for the sub-attribute "type", such as "home" or "work") when appropriate (e.g., for email addresses and URLs)."

Section 4.1.2 says what that means for particular attributes. For `emails`: "Service providers SHOULD canonicalize the value according to [RFC5321], e.g., "bjensen@example.com" instead of "bjensen@EXAMPLE.COM"." For `phoneNumbers`: "Service providers SHOULD canonicalize the value according to [RFC3966] format, when appropriate." For `ims`, service providers "SHOULD, when appropriate, remove all whitespace and convert the address to lowercase".

The words "when appropriate" leave a judgement to the service provider. A local phone number without a country code cannot become a global `tel` URI, because the missing part is unknown.

## Why it exists

The same address can be written in several ways. A client that reconciles Users across systems compares strings, and `bjensen@EXAMPLE.COM` and `bjensen@example.com` are two strings for one mailbox. If the service provider returns whatever each client wrote, every reader needs its own rules to decide what is equal, and two readers with different rules disagree about duplicates. Canonicalizing at the service provider puts the rule in one place.

## What non-compliance looks like

One client creates a User with the phone number `+1 201 555 0123` and another sends `+1-201-555-0123` for the same person. A service provider that returns each as written lets a synchronisation job report a difference on every run, and the job overwrites one spelling with the other each time. Canonicalizing too much is a fault as well: a service provider that lower-cases the local part of an email changes a part of the address that may be case sensitive.

## How ProtocolSoup tests it

`checkUserValues` in `values.go` calls three functions before a User is stored. `canonicalizeEmails` lower-cases the domain and keeps the local part. `canonicalizePhoneNumbers` writes a global number, one that begins with `+`, as a `tel` URI with hyphens where it had spaces, and leaves a local number or one with parameters as sent. `canonicalizeIMs` removes white space and lower-cases the address for the messaging services Section 4.1.2 names. The service provider canonicalizes these three attributes, by the rules Section 4.1.2 gives for each. A `type` is returned as the client sent it.

`TestEmailDomainIsCanonicalized` creates a User with `BJensen@EXAMPLE.COM` and asserts that `BJensen@example.com` is returned. `TestPhoneNumbersAndIMsAreCanonicalized` sends four phone numbers and two messaging addresses. It asserts that `+1 201 555 0123` becomes `tel:+1-201-555-0123`, that a number already in that form stays, and that a local number and one with an extension parameter are returned as sent. The `xmpp` address loses its spaces and capitals, and the one of type `other` does not.

The captured passing exchange is `values-are-canonicalized`. The conformance client creates a User with POST. The body has an email with an upper-case domain and a phone number written with spaces. The User the service provider returns has the domain in lower case and the number as a `tel` URI. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider does with a value, and no client request is refused under it.
