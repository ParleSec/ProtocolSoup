---
id: oidd-012
name: Request Objects may be signed with none and RS256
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
related_concepts:
  - jwt
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  request_object_signing_alg_values_supported OPTIONAL. JSON array
  containing a list of the JWS signing algorithms (alg values) supported
  by the OP for Request Objects, which are described in Section 6.1 of
  OpenID Connect Core 1.0 [OpenID.Core]. [...] Servers SHOULD support none
  and RS256.
summary: An OpenID Provider that accepts Request Objects supports the algorithms none and RS256 for them.
aliases:
  - request_object_signing_alg_values_supported
  - Request Object algorithms
  - none and RS256
---
## What this requires

Section 3: "request_object_signing_alg_values_supported OPTIONAL. JSON array containing a list of the JWS signing algorithms (alg values) supported by the OP for Request Objects, which are described in Section 6.1 of OpenID Connect Core 1.0 [OpenID.Core]." [...] "Servers SHOULD support none and RS256."

`none` means an unsigned Request Object. A Client registers which algorithm it will use, and the server holds it to that.

## Why it exists

A Client picks its Request Object algorithm from this list when it registers. With `none` and `RS256` both on offer, a Client that cannot sign and one that must sign can each use the same provider.

## What non-compliance looks like

An OpenID Provider accepts Request Objects and publishes no list. Clients guess, register an algorithm the server lacks, and have every request refused.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `request_object_signing_alg_values_supported` lists `none` and `RS256`, and Request Objects are validated against the algorithm each Client registered. `TestTheTwoMetadataDocumentsAgree` compares every member the OpenID Provider's configuration shares with its OAuth 2.0 authorization server metadata, and checks `request_object_signing_alg_values_supported` is `none` and `RS256`. `TestUnsignedRequestObjectIsAcceptedOnlyFromAClientRegisteredForNone` passes an unsigned Request Object for a Client registered with `request_object_signing_alg` `none`, which is accepted, and for Clients registered for a signature or for nothing, which are refused. It also refuses `alg` `none` with a signature attached.

The captured passing exchange is `configuration-request-object-signing-alg-values-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's request_object_signing_alg_values_supported includes none and RS256. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
