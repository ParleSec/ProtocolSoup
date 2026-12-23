---
id: oidr-017
name: RS256 is supported for signing Request Objects
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
  - front-channel-redirect
problem_domains:
  - authentication
  - federation
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  Servers SHOULD support RS256. The value none MAY be used.
summary: A Client can register RS256 as its request_object_signing_alg, and this OpenID Provider verifies RS256 Request Objects with the Client's registered key.
aliases:
  - request_object_signing_alg
  - RS256
  - Request Object
---
## What this requires

Section 2: "Servers SHOULD support RS256. The value none MAY be used."

The sentences are in the definition of `request_object_signing_alg`. A Client should be able to register RS256 and have its RS256 Request Objects verified. This OpenID Provider registers RS256 and `none`, and lists both in `request_object_signing_alg_values_supported`.

## Why it exists

RS256 is the algorithm every OpenID Connect implementation has. A Client that signs its requests needs one algorithm it can count on at any provider.

## What non-compliance looks like

A server supports Request Objects only with an algorithm of its own choosing, so a Client written against another provider cannot register the one it signs with.

## How ProtocolSoup tests it

`requestObjectSigningAlgs` in the OpenID Provider lists RS256 and `none`, and `validateRegistrationRequest` refuses any other value. `TestRequestObjectSigningAlgRS256Registers` registers a Client with a public RSA key and `request_object_signing_alg` RS256, reads RS256 back from the response, and has the provider verify a Request Object the test signed with that key.

The captured passing exchange is `request-object-signing-alg-rs256`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with request_object_signing_alg RS256 and a jwks that holds one RSA public key, generated for this exchange. The Client Registration Endpoint answers 201 Created and returns request_object_signing_alg RS256. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
