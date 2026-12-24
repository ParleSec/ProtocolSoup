---
id: oidr-013
name: jwks_uri and jwks are not used together
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - federation
  - key-management
related_concepts:
  - jwks
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  The jwks_uri and jwks parameters MUST NOT be used together.
summary: A Client registers its keys by reference with jwks_uri or by value with jwks, never both. A request with both is refused.
aliases:
  - jwks
  - jwks_uri
  - invalid_client_metadata
---
## What this requires

Section 2: "The jwks_uri and jwks parameters MUST NOT be used together."

`jwks_uri` passes the Client's keys by reference and `jwks` passes them by value. A Client Registration Request carries one of them at most.

## Why it exists

With both, the server has two sources for the same keys and nothing that says which one wins when they differ. An attacker who controls only one of them should not be able to add a key.

## What non-compliance looks like

A server registers both and tries the `jwks` keys first, then the `jwks_uri` keys. A key that was rotated out of the published set keeps working because it is still in the registered one.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` returns `invalid_client_metadata` when both are present. `TestRegistrationWithBothJWKSAndJWKSURIIsRefused` posts a `private_key_jwt` registration with a public JWK Set in `jwks` and an `https` `jwks_uri`, gets 400 with nothing registered, and then registers the same request twice more with only one of the two.

The captured passing exchange is `jwks-without-jwks-uri`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with a jwks and no jwks_uri. The Client Registration Endpoint answers 201 Created and returns the jwks. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `jwks-with-jwks-uri`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with both a jwks and a jwks_uri. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
