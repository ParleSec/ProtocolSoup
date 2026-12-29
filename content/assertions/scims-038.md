---
id: scims-038
name: An email address is canonicalized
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
  Service providers SHOULD canonicalize the value according to [RFC5321],
  e.g., "bjensen@example.com" instead of "bjensen@EXAMPLE.COM".
summary: A SCIM service provider puts an email address into canonical form, with the domain in lower case.
aliases:
  - email canonicalization
  - emails.value
  - lower-case email domain
  - RFC 5321 address
---
## What this requires

RFC 7643 Section 4.1.2, on `emails`: "Service providers SHOULD canonicalize the value according to [RFC5321], e.g., "bjensen@example.com" instead of "bjensen@EXAMPLE.COM"."

The example changes the domain and nothing else. In RFC 5321 the domain of a mailbox is not case sensitive, while the part before the `@` is to be treated as case sensitive, because only the receiving host knows what its mailbox names mean. A service provider therefore lowers the domain and leaves the local part alone. This makes the stored value differ from the one sent, which a client has to expect. RFC 7644 Section 3.1: "Similarly, a SCIM client SHOULD NOT expect a service provider to return SCIM resources with exactly the same schema and values as submitted."

## Why it exists

Email addresses are used to match people between systems, and the systems that do the matching often compare strings. With two spellings of one domain, the same mailbox looks like two. Once the service provider settles on one form, every client that reads the User gets the same string. The rule stops at what is safe: a service provider that lowered the local part as well could produce an address that a strict mail host does not deliver to the same person.

## What non-compliance looks like

One client writes `bjensen@EXAMPLE.COM` and another `bjensen@example.com`, and the service provider returns each as sent. An application that joins on the exact string sees two addresses and sends two invitations. A service provider that lowers everything returns `bjensen@example.com` for `BJensen@EXAMPLE.COM`, and has altered a part of the address it cannot interpret.

## How ProtocolSoup tests it

`canonicalizeEmails` in `values.go` finds the last `@` in each `emails` value and lower-cases what follows it. `checkUserValues`, in the same file, calls it for every User that is created, replaced or patched, so the canonical form is what is stored and returned. The `value` is rewritten in place, and the service provider does not add a `display` sub-attribute.

`TestEmailDomainIsCanonicalized` creates a User with the work address `BJensen@EXAMPLE.COM` and asserts 201 with the value `BJensen@example.com`: the domain in lower case and the local part as it was sent.

The captured passing exchange is `email-domain-in-lower-case`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body has an email whose domain is in upper case. The User the service provider returns has the domain in lower case and the local part as it was sent. The token request and the clean-up are not recorded. There is no captured failing exchange: the service provider changes the value and refuses no request because of it.
