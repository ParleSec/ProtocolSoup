---
id: oidc-085
name: Refreshed ID Token iat is the time of the refresh
protocols:
  - oidc
use_cases:
  - token-refresh
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["12.2"]
assertion_text: >-
  If an ID Token is returned as a result of a token refresh request, the
  following requirements apply: [...] its iat Claim MUST represent the
  time that the new ID Token is issued,
summary: The iat of an ID Token returned from a refresh is the time of the refresh.
aliases:
  - refreshed ID Token iat
  - token refresh
  - issued at
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "its iat Claim MUST represent the time that the new ID Token is issued,"

`iat` belongs to the token. `auth_time` belongs to the authentication. On refresh the first moves and the second does not.

## Why it exists

A Client limits how old a token it will accept using `iat`. A refreshed token that kept the original `iat` would look stale the moment it arrived.

## What non-compliance looks like

An OpenID Provider copies every Claim of the original ID Token into the refreshed one, `iat` and `exp` included. The Client receives a token that has already expired.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. `iat` is the clock time of the Refresh Response and `exp` is one hour after it. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`.

The captured passing exchange is `refreshed-id-token-iat`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The iat of the refreshed ID Token is later than the original's: it is the time of the refresh. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
