---
id: atjwt-008
name: exp claim present in a JWT access token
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.2"]
assertion_text: >-
  exp REQUIRED - as defined in Section 4.1.4 of [RFC7519].
summary: A JWT access token carries exp, the time after which it is no longer accepted.
aliases:
  - exp claim access token
  - access token expiry
  - access token lifetime
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for expiry reads: "exp REQUIRED - as defined in Section 4.1.4 of [RFC7519]."

RFC 7519 defines `exp` as the time on or after which the JWT must not be accepted, written as seconds since the epoch. Every JWT access token has one. A token that never expires is not allowed by this profile.

## Why it exists

A JWT access token is validated without contacting the authorization server, so the server cannot take it back by forgetting it. Expiry is the one limit that travels with the token. It bounds how long a stolen token works and how long a decision the user has since withdrawn stays in force. Section 4 makes the resource server enforce it, which only works if the claim is always there.

## What non-compliance looks like

An authorization server issues tokens with no `exp` for a batch client, so that the job never has to authenticate again. The token leaks from a log file two years later and still works.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. A token for `/oauth2/resource` expires an hour after it is issued. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange is `exp-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `exp` claim is a time after its `iat` claim. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it. The resource server's refusal of a token past its expiry is ATJWT-032.
