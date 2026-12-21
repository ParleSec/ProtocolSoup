---
id: atjwt-013
name: jti claim present in a JWT access token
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
  jti REQUIRED - as defined in Section 4.1.7 of [RFC7519].
summary: A JWT access token carries jti, an identifier unique to that token.
aliases:
  - jti claim access token
  - access token identifier
  - JWT ID
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the token identifier reads: "jti REQUIRED - as defined in Section 4.1.7 of [RFC7519]."

RFC 7519 defines `jti` as a unique identifier for the JWT, assigned so that the same value is not given to a different token. Two access tokens from the same server never share one, even when everything else about them is the same.

## Why it exists

An identifier gives each token a name that is not the token. Logs can record which token made a call without recording a credential. A revocation list can hold identifiers. A resource server that wants to refuse a replayed token has something to remember. Section 6 also relies on it when it describes a client obtaining a new token for each call so that the resource server sees different `jti` values.

## What non-compliance looks like

An authorization server derives `jti` from the user and client, so every token for the same pair has the same identifier. Revoking one token by its identifier revokes them all, and the audit log cannot tell two sessions apart.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange is `jti-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. It carries a `jti` claim. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
