---
id: oidc-078
name: JWK Set retains recently decommissioned signing keys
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["10.1.1"]
assertion_text: >-
  The JWK Set document at the jwks_uri SHOULD retain recently
  decommissioned signing keys for a reasonable period of time to
  facilitate a smooth transition.
summary: After a signing key is replaced, the JWK Set keeps publishing its public half for a while.
aliases:
  - key rotation
  - decommissioned signing keys
  - JWK Set retention
---
## What this requires

Section 10.1.1: "The JWK Set document at the jwks_uri SHOULD retain recently decommissioned signing keys for a reasonable period of time to facilitate a smooth transition."

Rotation adds a new key and starts signing with it. The old public key stays in the document so that tokens signed just before the change still verify.

## Why it exists

Tokens outlive the moment they were signed. Section 10.1.1 describes the verifier's side: "The verifier knows to go back to the jwks_uri location to re-retrieve the keys when it sees an unfamiliar kid value." If the old key had already gone, a token issued a minute before rotation would fail everywhere.

## What non-compliance looks like

An OpenID Provider replaces its JWK Set wholesale on rotation. Every ID Token and signed UserInfo Response in flight becomes unverifiable at once.

## How ProtocolSoup tests it

Rotation is in `internal/crypto/keys.go`. It keeps the public half of each replaced key in the published JWK Set, and the retained keys survive a restart. `TestRotateRetainsRetiredKeysAndPersists` rotates the key set and finds the keys it replaced still published and resolvable by `kid`, also after the set is reloaded from disk. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves.

There is no captured exchange. Showing it takes a key rotation between two requests. The rotation endpoint needs the operator's token, which a capture does not hold.
