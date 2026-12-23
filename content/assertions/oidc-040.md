---
id: oidc-040
name: Token Response carries id_token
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
  In addition to the response parameters specified by OAuth 2.0, the
  following parameters MUST be included in the response: id_token ID Token
  value associated with the authenticated session.
summary: A successful Token Response to an OpenID Connect request carries id_token.
aliases:
  - id_token in Token Response
  - Token Response
  - ID Token from the Token Endpoint
---
## What this requires

Section 3.1.3.3: "In addition to the response parameters specified by OAuth 2.0, the following parameters MUST be included in the response: id_token ID Token value associated with the authenticated session."

OAuth 2.0 defines `access_token`, `token_type`, `expires_in` and `refresh_token`. OpenID Connect adds `id_token`, and for a request with the `openid` scope value it is always there.

## Why it exists

The ID Token is the result of the sign-in. An Access Token alone says the Client may call an API. It does not say who authenticated, when, or for which Client.

## What non-compliance looks like

An OpenID Provider returns an ID Token only when the Client also asks for `profile`. A Relying Party that requests `openid` alone gets no ID Token and has to treat the UserInfo Response as proof of sign-in.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A code issued for a scope that contains `openid` is answered with `id_token` beside the Access Token. `TestTokenResponseCarriesAnIDTokenABearerTokenAndNoStore` redeems a code and reads the Token Response: `token_type` is `Bearer`, `id_token` is present, and the response has the header `Cache-Control: no-store`.

The captured passing exchange is `token-response-id-token`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Token Response carries id_token beside access_token. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
