---
id: atjwt-004
name: RS256 supported by the authorization server and the resource server
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - resource-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
  - jwks
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.1"]
assertion_text: >-
  Authorization servers and resource servers conforming to this
  specification MUST include RS256 (as defined in [RFC7518]) among their
  supported signature algorithms.
summary: Both the authorization server and the resource server support RS256 for JWT access tokens.
aliases:
  - RS256 mandatory to implement
  - access token signature algorithm
  - RS256 support
---
## What this requires

Section 2.1: "Authorization servers and resource servers conforming to this specification MUST include RS256 (as defined in [RFC7518]) among their supported signature algorithms."

RS256 is RSASSA-PKCS1-v1_5 with SHA-256. The rule binds both roles: an authorization server must be able to sign with it, and a resource server must be able to verify it. Either may support other algorithms as well.

## Why it exists

The profile exists so that an authorization server from one vendor and a resource server from another work together without bilateral agreement. That needs one algorithm both are certain to have. RS256 is the one every JOSE library implements, which makes it the floor. A deployment may prefer another algorithm, but it can always fall back to this one.

## What non-compliance looks like

An authorization server signs only with EdDSA. A resource server built on a library without EdDSA support cannot validate any token, and the two cannot be used together although both claim to follow the profile.

## How ProtocolSoup tests it

Both roles run in ProtocolSoup. The authorization server at `/oauth2` signs every access token with RS256, and `/oauth2/resource` validates RS256 signatures. `TestAccessTokenIsSignedWithRS256UnderAPublishedKey` checks `alg` on an issued token, validates the token under the published JWK Set, and presents it at the resource, which answers 200.

The captured passing exchange, `rs256-issued-and-accepted`, fetches the metadata and JWK Set, requests a token as `machine-client`, validates it as an RS256-signed access token under that set, and presents it to `GET /oauth2/resource`, which accepts it. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
