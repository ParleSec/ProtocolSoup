---
id: oidc-045
name: at_hash present when the Implicit Flow returns an Access Token
protocols:
  - oidc
use_cases:
  - single-page-app-login
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - user-agent
  - public-client
patterns:
  - front-channel-redirect
  - nonce-bound
problem_domains:
  - authentication
related_concepts:
  - id-token
  - access-token
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.2.2.10"]
assertion_text: >-
  If the ID Token is issued from the Authorization Endpoint with an
  access_token value, which is the case for the response_type value
  id_token token, this is REQUIRED; it MAY NOT be used when no Access
  Token is issued, which is the case for the response_type value id_token.
summary: When the Implicit Flow returns an Access Token beside the ID Token, the ID Token carries at_hash. With no Access Token it does not.
aliases:
  - at_hash
  - Access Token hash
  - id_token token
---
## What this requires

Section 3.2.2.10: "If the ID Token is issued from the Authorization Endpoint with an access_token value, which is the case for the response_type value id_token token, this is REQUIRED; it MAY NOT be used when no Access Token is issued, which is the case for the response_type value id_token."

`at_hash` is a hash of the Access Token in the same response. The hash is SHA-256 for an RS256 ID Token: the left half of the hash of the value's ASCII octets, base64url-encoded.

## Why it exists

The two tokens arrive side by side in a fragment, where either can be swapped. Section 16.11: "The at_hash in the ID Token enables Clients to prevent Access Token substitution." The signed ID Token vouches for the Access Token next to it.

## What non-compliance looks like

An OpenID Provider omits `at_hash` for `id_token token`. An attacker replaces the Access Token in the fragment with one issued for their own account, and the Client fetches the attacker's profile under the victim's sign-in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. For `id_token token` it issues the Access Token first and puts its hash in the ID Token. For `id_token` there is no Access Token and no `at_hash`. `TestAuthorizationEndpointIDTokenCarriesNonceAndTheHashClaims` runs the response types `id_token`, `id_token token`, `code id_token` and `code id_token token` and reads the ID Token from the fragment: `nonce` is the request's value, `at_hash` is present exactly when an Access Token is returned beside it and `c_hash` exactly when a code is, and each is the left half of the SHA-256 hash of the value, base64url-encoded. `TestIDTokenHashClaims` computes `at_hash` and `c_hash` for an ID Token and checks each is the base64url encoding of the left half of the hash, present only when its value is returned.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
