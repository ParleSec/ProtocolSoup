---
id: oidd-022
name: Configuration omits Claims with zero elements
protocols:
  - oidc
use_cases:
  - discovery
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - metadata-discovery
problem_domains:
  - discovery
normative_level: MUST
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["4.2"]
assertion_text: >-
  Claims with zero elements MUST be omitted from the response.
summary: A metadata value that would be an empty array is left out of the configuration.
aliases:
  - Claims with zero elements
  - empty arrays
  - omitted metadata
---
## What this requires

Section 4.2: "Claims with zero elements MUST be omitted from the response."

Many metadata values are arrays. A provider with nothing to list omits the member, and the member's default then applies.

## Why it exists

For several members absence has a defined meaning, a default list. An empty array would say something else: that nothing at all is supported. A Relying Party should not have to guess which was meant.

## What non-compliance looks like

An OpenID Provider serialises an unset list as an empty array. A Relying Party reads `grant_types_supported` as empty and concludes no grant works.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document's optional lists are omitted when they have no elements. `TestMetadataDocumentsOmitClaimsWithZeroElements` walks the configuration and the authorization server metadata and fails on any member that is an empty array or null.

The captured passing exchange is `configuration-without-empty-arrays`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. No member of the document is an array with zero elements. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
