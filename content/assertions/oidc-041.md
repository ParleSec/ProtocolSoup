---
id: oidc-041
name: Token Response is sent with Cache-Control no-store
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - back-channel
problem_domains:
  - authentication
  - authorization
related_concepts:
  - id-token
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.3.3"]
assertion_text: >-
  All Token Responses that contain tokens, secrets, or other sensitive
  information MUST include the following HTTP response header fields and
  values: [...] Cache-Control no-store
summary: Every Token Response that carries tokens is sent with Cache-Control no-store.
aliases:
  - Cache-Control no-store
  - Token Response caching
  - no-store
---
## What this requires

Section 3.1.3.3: "All Token Responses that contain tokens, secrets, or other sensitive information MUST include the following HTTP response header fields and values:" [...] "Cache-Control no-store"

The header tells every cache between the Token Endpoint and the Client, and the Client's own HTTP cache, not to keep the response.

## Why it exists

A cached Token Response is a copy of the tokens outside the Client's control, on a disk or in a shared proxy. Section 16.4 states the stake: "Access Tokens represent an End-User's authorization and MUST NOT be exposed to unauthorized parties."

## What non-compliance looks like

A Token Endpoint sends tokens with default caching headers. A corporate proxy stores the response and serves it from its cache.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. Every response it writes, success or error, for a code or for a Refresh Token, has `Cache-Control: no-store`. `TestTokenResponseCarriesAnIDTokenABearerTokenAndNoStore` redeems a code and reads the Token Response: `token_type` is `Bearer`, `id_token` is present, and the response has the header `Cache-Control: no-store`. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`.

The captured passing exchange is `token-response-no-store`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Token Response carries tokens and is sent with the header Cache-Control: no-store. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
