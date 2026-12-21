---
id: atjwt-001
name: JWT access tokens are signed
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
  JWT access tokens MUST be signed.
summary: A JWT access token always carries a signature.
aliases:
  - signed access token
  - JWS access token
  - access token signature
---
## What this requires

Section 2.1 opens with four words: "JWT access tokens MUST be signed."

An access token of this profile is a JWS: a header, a claims set and a signature over both. The profile does not allow a token that is only encoded, and it does not allow encryption to stand in for the signature. An encrypted token is a signed token that has then been encrypted.

## Why it exists

A JWT access token carries its meaning in its claims. The resource server reads who the token is for, what it permits and when it ends from the token itself, without asking the authorization server. The signature is the only thing that ties those claims to the authorization server. Without it, anyone can write a claims set that grants whatever they want.

## What non-compliance looks like

An authorization server issues base64url-encoded JSON as a token and relies on TLS between the client and the API to keep it safe. Any client can edit the `scope` or `sub` of its own token and present it again.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAccessTokenIsSignedWithRS256UnderAPublishedKey` requests a token, checks that the signature part is not empty, that `alg` is `RS256` and `kid` names the server's published RSA key, and that the token validates under the published JWK Set. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange, `signature-verifies-under-the-published-key`, fetches the server's metadata and the JWK Set at its `jwks_uri`, requests a token as `machine-client`, and verifies the signature under a key of that set. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
