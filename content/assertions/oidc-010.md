---
id: oidc-010
name: ID Token header carries no x5u, x5c, jku or jwk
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
  - key-management
related_concepts:
  - id-token
  - jwks
normative_level: SHOULD NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  ID Tokens SHOULD NOT use the JWS or JWE x5u, x5c, jku, or jwk Header
  Parameter fields.
summary: The JOSE Header of an ID Token names its key with kid, and does not carry the key or a URL to fetch it from.
aliases:
  - x5u x5c jku jwk
  - JOSE Header
  - key reference in ID Token
---
## What this requires

Section 2: "ID Tokens SHOULD NOT use the JWS or JWE x5u, x5c, jku, or jwk Header Parameter fields."

`x5u`, `x5c`, `jku` and `jwk` each put a key, or the address of one, inside the token. An ID Token points at its key with `kid`, and the Relying Party finds that key in the JWK Set the configuration names.

## Why it exists

A key that travels with the token proves nothing: an attacker signs with their own key and attaches it. The keys a Relying Party trusts come from the `jwks_uri` of the Issuer it already knows, so the token has no need to carry one, and a verifier that reads these header fields is one step from trusting them.

## What non-compliance looks like

An OpenID Provider puts `jku` in its ID Token headers. A Relying Party library that follows the URL fetches keys from wherever the token says, and accepts a token an attacker signed.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. Its JOSE Header carries `alg`, `kid` and `typ`, and none of the four fields. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves.

The captured passing exchange is `id-token-header-without-key-fields`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The JOSE Header of the ID Token in the Token Response has no x5u, x5c, jku or jwk Header Parameter. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
