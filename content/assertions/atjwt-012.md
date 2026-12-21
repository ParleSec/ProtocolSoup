---
id: atjwt-012
name: iat claim present in a JWT access token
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
  iat REQUIRED - as defined in Section 4.1.6 of [RFC7519]. This claim
  identifies the time at which the JWT access token was issued.
summary: A JWT access token carries iat, the time at which it was issued.
aliases:
  - iat claim access token
  - access token issued at
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the issue time reads: "iat REQUIRED - as defined in Section 4.1.6 of [RFC7519]. This claim identifies the time at which the JWT access token was issued."

The value is seconds since the epoch. It is the time this token was issued, which for a token obtained with a refresh token is later than the time the user signed in.

## Why it exists

The issue time lets a resource server reason about a token's age without knowing the server's lifetime policy: to refuse tokens issued before a known compromise, to require a recent token for a sensitive call, or to notice a token dated in the future. It is also what makes a token's lifetime visible, as the distance between `iat` and `exp`.

## What non-compliance looks like

An authorization server sets `iat` to the time of the original sign-in on every refreshed token, or leaves it out. A resource server that requires a token issued in the last five minutes for a sensitive action can never be satisfied, or is always satisfied.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange is `iat-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. It carries an `iat` claim. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
