---
id: atjwt-032
name: Token rejected at or after its exp time
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - resource-server
  - authorization-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  The current time MUST be before the time represented by the "exp" claim.
summary: A resource server rejects a JWT access token once the current time reaches its exp claim.
aliases:
  - exp check resource server
  - expired access token
  - token expiry validation
---
## What this requires

Section 4: "The current time MUST be before the time represented by the "exp" claim."

A token is good strictly before its expiry time. The bullet goes on to allow for clocks that disagree: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew."

## Why it exists

Expiry is the one limit a self-contained token carries with it. The authorization server chose a lifetime to bound the damage of a leak and to make the client come back, at which point it can refuse. None of that happens unless resource servers stop accepting the token at the time it names. An unchecked `exp` turns every access token into a permanent credential.

## What non-compliance looks like

A resource server caches the result of token validation by token string for a day. A token that expired after an hour keeps working until the cache entry is dropped.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceChecksValidityExpiryAndScope` mints a token for this resource that has already expired, presents it, and gets 401 `invalid_token`. `TestValidateAccessTokenRunsEachRFC9068Check` validates an expired token directly and checks it is refused.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. The request is made before the token's `exp`. There is no failing exchange. An access token of this server expires an hour after it is issued, and a capture does not hold a token that long. The server issues no already-expired token on request, and the conformance client cannot sign one, since only the authorization server holds the key. The self-test covers the refusal.
