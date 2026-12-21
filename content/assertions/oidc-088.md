---
id: oidc-088
name: Refreshed ID Token has no nonce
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
  - nonce-bound
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: SHOULD NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["12.2"]
assertion_text: >-
  If an ID Token is returned as a result of a token refresh request, the
  following requirements apply: [...] it SHOULD NOT have a nonce Claim,
  even when the ID Token issued at the time of the original authentication
  contained nonce; however, if it is present, its value MUST be the same
  as in the ID Token issued at the time of the original authentication,
  and
summary: An ID Token returned from a refresh normally has no nonce. If it has one, it is the nonce of the original request.
aliases:
  - refreshed ID Token nonce
  - token refresh
  - nonce claim
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "it SHOULD NOT have a nonce Claim, even when the ID Token issued at the time of the original authentication contained nonce; however, if it is present, its value MUST be the same as in the ID Token issued at the time of the original authentication, and"

The nonce tied the first ID Token to an Authentication Request. A Refresh Request has no nonce parameter, so there is nothing new to echo.

## Why it exists

A Client checks the nonce against a value it stored for one request and then discards it. A nonce in a refreshed token would be compared with a value the Client no longer holds, or with a new request's value it could never match.

## What non-compliance looks like

An OpenID Provider generates a fresh random nonce for each refreshed ID Token. A Client library that validates nonce whenever it is present rejects every refresh.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. It has no `nonce` Claim. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`. `TestRefreshIDTokenPreservesAuthTimeAndOmitsNonce` refreshes as a public Client and finds the original `auth_time` and no `nonce` in the new ID Token.

The captured passing exchange is `refreshed-id-token-without-nonce`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The original ID Token carries the nonce of the Authentication Request. The refreshed ID Token has no nonce Claim. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
