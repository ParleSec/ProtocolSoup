---
id: oidc-087
name: Refreshed ID Token auth_time is the original authentication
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
  following requirements apply: [...] if the ID Token contains an
  auth_time Claim, its value MUST represent the time of the original
  authentication - not the time that the new ID token is issued,
summary: The auth_time of an ID Token returned from a refresh is the time of the original authentication.
aliases:
  - refreshed ID Token auth_time
  - token refresh
  - time of authentication
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "if the ID Token contains an auth_time Claim, its value MUST represent the time of the original authentication - not the time that the new ID token is issued,"

Refreshing is not authenticating. The End-User was not involved, so the time they last authenticated has not moved.

## Why it exists

A Client enforces `max_age` with `auth_time`. If refreshing reset it, a Client could keep a session looking freshly authenticated for ever just by refreshing, and its own age limit would mean nothing.

## What non-compliance looks like

An OpenID Provider sets `auth_time` to the current time in every ID Token it issues. A Relying Party's five-minute reauthentication rule is satisfied by a sign-in from last week.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. The time of the sign-in is kept with the Refresh Token and becomes `auth_time`. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`. `TestRefreshIDTokenPreservesAuthTimeAndOmitsNonce` refreshes as a public Client and finds the original `auth_time` and no `nonce` in the new ID Token.

The captured passing exchange is `refreshed-id-token-auth-time`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The auth_time of the refreshed ID Token is the auth_time of the original, the time the End-User signed in. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
