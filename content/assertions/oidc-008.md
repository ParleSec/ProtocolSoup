---
id: oidc-008
name: ID Token is signed using JWS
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  ID Tokens MUST be signed using JWS [JWS] and optionally both signed and
  then encrypted using JWS [JWS] and JWE [JWE] respectively, thereby
  providing authentication, integrity, non-repudiation, and optionally,
  confidentiality, per Section 16.14.
summary: An ID Token is a JWT signed with JWS. Encryption is optional and comes after the signature.
aliases:
  - ID Token signature
  - JWS
  - signed ID Token
---
## What this requires

Section 2: "ID Tokens MUST be signed using JWS [JWS] and optionally both signed and then encrypted using JWS [JWS] and JWE [JWE] respectively, thereby providing authentication, integrity, non-repudiation, and optionally, confidentiality, per Section 16.14."

Every ID Token has a JOSE Header, a payload and a signature. If it is also encrypted, the signed token is what gets encrypted, so the Relying Party still finds a signature inside.

## Why it exists

The signature is what makes an ID Token evidence. Section 16.3 describes the alternative: "An Attacker might generate a bogus token or modify the token contents (such as Claims values or the signature) of an existing parseable token, causing the RP to grant inappropriate access to the Client." A signed token that passed through a browser can still be trusted, because the Relying Party checks it against the OpenID Provider's published key.

## What non-compliance looks like

An OpenID Provider returns the Claims as plain JSON in `id_token`, or as an encrypted JWT with no signature inside. A Relying Party cannot tell who produced the Claims.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. It is signed with the OpenID Provider's RSA key. This OpenID Provider does not encrypt ID Tokens. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves.

The captured passing exchange is `id-token-signed`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. It then fetches the JWK Set at the jwks_uri. The ID Token is a JWS with the alg RS256, and its signature verifies with the published key its kid names. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
