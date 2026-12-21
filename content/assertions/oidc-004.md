---
id: oidc-004
name: ID Token carries exp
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
  exp REQUIRED. Expiration time on or after which the ID Token MUST NOT be
  accepted by the RP when performing authentication with the OP.
summary: Every ID Token carries exp, the time on or after which a Relying Party no longer accepts it.
aliases:
  - exp claim
  - ID Token expiry
  - ID Token lifetime
---
## What this requires

Section 2: "exp REQUIRED. Expiration time on or after which the ID Token MUST NOT be accepted by the RP when performing authentication with the OP."

`exp` is a JSON number, the count of seconds since 1970-01-01T00:00:00Z. The OpenID Provider chooses the lifetime. The Relying Party does the refusing.

## Why it exists

An ID Token that leaks, from a log or a browser history, stays useful to an attacker for as long as a Relying Party accepts it. `exp` bounds that time. The definition of the Claim allows for clocks that disagree: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew."

## What non-compliance looks like

An OpenID Provider issues ID Tokens without `exp`, or with one a year ahead. A token copied from a proxy log signs the attacker in months later.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. `exp` is one hour after `iat`. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-exp`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries exp, a time after the response. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
