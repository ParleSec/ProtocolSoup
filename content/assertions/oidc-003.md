---
id: oidc-003
name: ID Token aud contains the client_id of the Relying Party
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
problem_domains:
  - authentication
related_concepts:
  - id-token
  - jwt
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  aud REQUIRED. Audience(s) that this ID Token is intended for. It MUST
  contain the OAuth 2.0 client_id of the Relying Party as an audience
  value.
summary: The aud of every ID Token contains the client_id of the Relying Party the token was issued to.
aliases:
  - aud claim
  - ID Token audience
  - client_id in aud
---
## What this requires

Section 2: "aud REQUIRED. Audience(s) that this ID Token is intended for. It MUST contain the OAuth 2.0 client_id of the Relying Party as an audience value."

`aud` is a string or an array of strings. Whatever else it holds, the `client_id` of the Client that made the Authentication Request is in it.

## Why it exists

An ID Token is proof of authentication for one Client. Section 16.11 lists `aud` among the Claims that let a Client detect substitution: "Using the ID Token, the Client is capable of detecting the Token Substitution Attack." Without the Client's own identifier in `aud`, a token issued to one application could be replayed to sign in to another.

## What non-compliance looks like

An OpenID Provider sets `aud` to its own Issuer Identifier, or to a resource server. A Relying Party that validates the token rejects it, and one that does not validate accepts ID Tokens that were issued to other Clients.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. `aud` is the `client_id` of the Client the Authorization Code or the response was issued to. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-aud`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries aud, and public-app's client_id is an audience value. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
