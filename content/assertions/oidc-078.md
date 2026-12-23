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
summary: After a signing key is replaced, the JWK Set keeps publishing its public half until nothing the key signed can still be valid.
aliases:
  - key rotation
  - decommissioned signing keys
  - JWK Set retention
---
## What this requires

Section 10.1.1: "The JWK Set document at the jwks_uri SHOULD retain recently decommissioned signing keys for a reasonable period of time to facilitate a smooth transition."

Rotation adds a new key and starts signing with it. The old public key stays in the document so that tokens signed just before the change still verify.

The specification gives the period no length. What makes a length reasonable is what the key signed: a verifier can need the key for as long as something signed with it is still valid, and not after.

## Why it exists

Tokens outlive the moment they were signed. Section 10.1.1 describes the verifier's side: "The verifier knows to go back to the jwks_uri location to re-retrieve the keys when it sees an unfamiliar kid value." If the old key had already gone, a token issued a minute before rotation would fail everywhere.

## What non-compliance looks like

An OpenID Provider replaces its JWK Set wholesale on rotation. Every ID Token and signed UserInfo Response in flight becomes unverifiable at once.

## How ProtocolSoup tests it

Rotation is in `internal/crypto/keys.go`. It records when each key was replaced and keeps the key's public half in the published JWK Set for the longest lifetime of anything the key set signs, counted from the rotation. Each package that signs with the key set declares that lifetime from the constant it sets `exp` with. The longest is the seven days of a refresh token; an ID Token and an access token last an hour, and a `jwt_vc_json`, `jwt_vc_json-ld` or `ldp_vc` Credential a day. When the period ends, nothing the key signed can still be valid, and the key is removed from the JWK Set and from the key store.

`TestRetiredKeyIsPublishedForTheRetentionPeriodAndThenDropped` rotates a key set that is backed by a key store. It finds the replaced keys published and resolvable by `kid` after the rotation, after a reload, and a minute before the period ends. With the rotation dated just over one period ago, a reload finds them in neither the JWK Set nor the key store file. `TestRetiredKeyLeavesARunningKeySetWhenItsPeriodEnds` shows the same without a restart: of two rotations, the keys of the one that is a full period old leave and the keys of the other stay. `TestRetiredKeyWithNoRecordedTimeCountsFromTheLastRotation` loads a key store written before retirement times were recorded, and finds its retired keys counted from the store's last rotation. `TestRetiredKeyRetentionIsTheLongestDeclaredLifetime` checks that the period is the longest declared lifetime.

`TestJWKSetHoldsARetiredKeyUntilNothingItSignedCanBeValid` runs the Authorization Code Flow, rotates the signing key, and requests the JWK Set at the `jwks_uri`. The ID Token signed before the rotation verifies under the retired key the document holds, after the rotation and a minute before the period ends. After the period the document holds the current key and not the retired one. The test also checks that an ID Token, an access token and a refresh token are each valid for no longer than the period. `TestKeyRotationSaysUntilWhenTheReplacedKeysArePublished` sends the operator's rotation request and reads the time the replaced keys leave from its response. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves.

There is no captured exchange. Showing it takes a key rotation between two requests. The rotation endpoint needs the operator's token, which a capture does not hold.
