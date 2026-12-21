---
id: oidc-084
name: Refreshed ID Token keeps sub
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
  following requirements apply: [...] its sub Claim Value MUST be the same
  as in the ID Token issued when the original authentication occurred,
summary: An ID Token returned from a refresh has the same sub as the one issued at the original authentication.
aliases:
  - refreshed ID Token sub
  - token refresh
  - Refresh Response
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "its sub Claim Value MUST be the same as in the ID Token issued when the original authentication occurred,"

The refreshed token is about the End-User who signed in. Nothing that happened since changes that.

## Why it exists

A Refresh Token is used when the End-User is not there. The new ID Token is a fresh copy of an old fact: the same person, authenticated at the same moment, for the same Client. A Client that receives a different `sub` on refresh would have to choose between ending the session and silently switching accounts.

## What non-compliance looks like

An OpenID Provider recomputes pairwise identifiers with a new salt after a redeploy. Refreshed ID Tokens name the same person with a different `sub`.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. `sub` is the End-User the Refresh Token was issued for, derived for the Client the same way as at the sign-in. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`.

The captured passing exchange is `refreshed-id-token-sub`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The sub of the refreshed ID Token is the sub of the original. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
