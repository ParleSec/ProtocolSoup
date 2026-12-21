---
id: atjwt-003
name: JWT access tokens do not use the none algorithm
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.1"]
assertion_text: >-
  JWT access tokens MUST NOT use "none" as the signing algorithm.
summary: A JWT access token never names none as its signing algorithm.
aliases:
  - alg none access token
  - unsecured JWT access token
  - unsigned access token
---
## What this requires

Section 2.1: "JWT access tokens MUST NOT use "none" as the signing algorithm."

`none` is the JWS algorithm of an unsecured JWT: the header says `"alg":"none"` and the signature part is empty. This row binds the authorization server, which must never issue such a token. The resource server's side of the rule is in Section 4, where a token with that algorithm has to be refused.

## Why it exists

An unsecured JWT is a claims set anyone can write. Many JWT libraries have, at some point, accepted `none` when the caller did not pin the algorithm, so a token of that kind is both worthless as proof and a known way to attack verifiers. The profile forbids it on both sides so that neither side depends on the other to get it right.

## What non-compliance looks like

A development build of an authorization server is configured without a signing key and falls back to issuing unsecured JWTs. The configuration reaches production, and every API that does not explicitly reject `none` accepts forged tokens.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. There is no configuration in which it issues an unsecured token. `TestAccessTokenIsSignedWithRS256UnderAPublishedKey` checks that `alg` is `RS256` and that the signature part is not empty.

The captured passing exchange is `algorithm-is-not-none`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `alg` header is `RS256`, not `none`, and it carries a signature. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it. The refusal of a token that names `none` is shown under ATJWT-030.
