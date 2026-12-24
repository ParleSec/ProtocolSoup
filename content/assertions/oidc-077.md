---
id: oidc-077
name: Signing key is published in the JWK Set and named by kid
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
  - key-management
  - authentication
related_concepts:
  - jwks
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["10.1"]
assertion_text: >-
  The private key used to sign the content MUST be associated with a
  public key used for signature verification published by the sender in
  its JWK Set document. If there are multiple keys in the referenced JWK
  Set document, a kid value MUST be provided in the JOSE Header.
summary: The key that signs an ID Token has its public half in the OpenID Provider's JWK Set, and the token names it with kid.
aliases:
  - JWK Set
  - kid
  - signing key
---
## What this requires

Section 10.1: "The private key used to sign the content MUST be associated with a public key used for signature verification published by the sender in its JWK Set document. If there are multiple keys in the referenced JWK Set document, a kid value MUST be provided in the JOSE Header."

The JWK Set is the document at `jwks_uri`. When it holds more than one key, the JOSE Header of each signed message says which one with `kid`.

## Why it exists

A Relying Party verifies signatures with keys it fetched from the Issuer it trusts. A key that is not published cannot be verified against, and without `kid` a verifier facing several keys would have to try each.

## What non-compliance looks like

An OpenID Provider starts signing with a new key before publishing it. Every Relying Party rejects every ID Token until someone notices.

## How ProtocolSoup tests it

The key set lives in `internal/crypto/keys.go` and is served at `/oidc/.well-known/jwks.json`. Every token is signed with the current key and carries its `kid`. The key and its `kid` are read from the key set in one step, so a key rotation cannot put one key's `kid` on a token another key signed. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves.

The captured passing exchange is `id-token-key-in-jwk-set`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. It then fetches the JWK Set at the jwks_uri. The ID Token is a JWS with the alg RS256, and its signature verifies with the published key its kid names. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
