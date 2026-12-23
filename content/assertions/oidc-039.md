---
id: oidc-039
name: Token Response token_type is Bearer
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
  The OAuth 2.0 token_type response parameter value MUST be Bearer, as
  specified in OAuth 2.0 Bearer Token Usage [RFC6750], unless another
  Token Type has been negotiated with the Client.
summary: The token_type of a Token Response is Bearer, unless the Client and the server have agreed on another type.
aliases:
  - token_type Bearer
  - Bearer token
  - Token Response
---
## What this requires

Section 3.1.3.3: "The OAuth 2.0 token_type response parameter value MUST be Bearer, as specified in OAuth 2.0 Bearer Token Usage [RFC6750], unless another Token Type has been negotiated with the Client."

`token_type` tells the Client how to present the Access Token. `Bearer` means in an `Authorization: Bearer` header, as RFC 6750 defines.

## Why it exists

Every OpenID Connect Client can use a Bearer token, so it is the type a Client gets when it has not asked for anything else. A Client that does not know the type it is handed cannot call the UserInfo Endpoint.

## What non-compliance looks like

An OpenID Provider returns `token_type` `mac`, or leaves the member out. A Relying Party library that checks the value rejects the Token Response.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. It returns `token_type` `Bearer`. A Client that sends a DPoP proof with its Token Request has negotiated another type and receives `token_type` `DPoP` (RFC 9449 Section 5). `TestTokenResponseCarriesAnIDTokenABearerTokenAndNoStore` redeems a code and reads the Token Response: `token_type` is `Bearer`, `id_token` is present, and the response has the header `Cache-Control: no-store`.

The captured passing exchange is `token-type-bearer`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Token Request carries no DPoP proof, so no other Token Type is negotiated, and the token_type of the Token Response is Bearer. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
