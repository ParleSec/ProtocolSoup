---
id: oidc-086
name: Refreshed ID Token keeps aud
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
  following requirements apply: [...] its aud Claim Value MUST be the same
  as in the ID Token issued when the original authentication occurred,
summary: An ID Token returned from a refresh has the same aud as the one issued at the original authentication.
aliases:
  - refreshed ID Token aud
  - token refresh
  - audience
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "its aud Claim Value MUST be the same as in the ID Token issued when the original authentication occurred,"

The token is for the Client that was signed in to, which is also the only Client that can redeem the Refresh Token.

## Why it exists

A Refresh Token is used when the End-User is not there. The new ID Token is a fresh copy of an old fact: the same person, authenticated at the same moment, for the same Client. The audience is part of what the Client validates, and it validates the refreshed token exactly as it did the first.

## What non-compliance looks like

An OpenID Provider adds the resource servers named in a narrower `scope` to the `aud` of refreshed ID Tokens. Clients that require an exact audience reject them.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. `aud` is the `client_id` the Refresh Token is bound to. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`.

The captured passing exchange is `refreshed-id-token-aud`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The aud of the refreshed ID Token is the aud of the original. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
