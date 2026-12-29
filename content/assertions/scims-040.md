---
id: scims-040
name: An instant messaging address loses white space and upper case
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
  No official canonicalization rules exist for all instant messaging
  addresses, but service providers SHOULD, when appropriate, remove all
  whitespace and convert the address to lowercase.
summary: A service provider removes white space from an instant messaging address and lower-cases it, when it knows the messaging service the address belongs to.
aliases:
  - ims
  - instant messaging address
  - xmpp address
  - ims canonicalization
---
## What this requires

RFC 7643 Section 4.1.2 says of `ims`: "No official canonicalization rules exist for all instant messaging addresses, but service providers SHOULD, when appropriate, remove all whitespace and convert the address to lowercase."

There are two operations, and "when appropriate" decides which addresses get them. The `type` sub-attribute says which messaging service an address belongs to: "The "type" sub-attribute SHOULD take one of the following values: "aim", "gtalk", "icq", "xmpp", "msn", "skype", "qq", "yahoo", or "other" (representing currently popular IM services at the time of this writing)." This service provider canonicalizes an address whose type is one of the eight named services. An address of type `other`, or with no type, belongs to a service it does not know. It cannot tell whether case or spaces matter there, so the address stays as the client sent it.

## Why it exists

An instant messaging address typed by a person arrives with stray spaces and mixed case. No single specification covers every service, so a service provider has no parser to fall back on. The RFC gives it one simple rule. With it, two clients that send the same address in different case end up with the same stored value, and a comparison of the two holds. Without it, the User carries what looks like two addresses for one account.

## What non-compliance looks like

A client creates a User with an XMPP address that has a leading space and capitals, and the service provider returns the value exactly as sent. A second client compares it with the lower-case address in its own directory, sees a difference, and sends an update on every synchronization run. The service provider keeps the variant it was last sent, and the two clients overwrite each other. A service provider that applies the rule to everything has the opposite fault: it lower-cases an address of a service where case is significant, and the stored address no longer names the account.

## How ProtocolSoup tests it

`canonicalizeIMs` in `values.go` looks up the `type` of each address, without regard to case, in `messagingServices`, the list of the eight services the section names. For a match it removes all white space from the value and lower-cases it. `checkUserValues` calls it for a User sent with POST or PUT and for the result of a PATCH.

`TestPhoneNumbersAndIMsAreCanonicalized` creates a User with two addresses. ` Babs Jensen@Example.COM`, with a leading space and type `xmpp`, is returned as `babsjensen@example.com`. `Babs Jensen`, of type `other`, is returned as sent.

The captured passing exchange is `im-address-in-lower-case`. The conformance client creates a User with POST. The body has an XMPP address written with a leading space and upper-case letters, and the User the service provider returns has it with no white space and in lower case. The token request and the clean-up are not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider accepts or does, so no request a client sends is refused under it.
