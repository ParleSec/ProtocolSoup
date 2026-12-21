---
id: oidc-083
name: Refreshed ID Token keeps iss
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
  following requirements apply: [...] its iss Claim Value MUST be the same
  as in the ID Token issued when the original authentication occurred,
summary: An ID Token returned from a refresh has the same iss as the one issued at the original authentication.
aliases:
  - refreshed ID Token iss
  - token refresh
  - Refresh Response
---
## What this requires

Section 12.2: "If an ID Token is returned as a result of a token refresh request, the following requirements apply:" [...] "its iss Claim Value MUST be the same as in the ID Token issued when the original authentication occurred,"

The Issuer does not change between a sign-in and a refresh.

## Why it exists

A Refresh Token is used when the End-User is not there. The new ID Token is a fresh copy of an old fact: the same person, authenticated at the same moment, for the same Client. `iss` and `sub` together are the End-User's identity at the Client, and a change in either would point the session at a different account.

## What non-compliance looks like

An OpenID Provider that has moved host signs refreshed ID Tokens with its new Issuer Identifier. Relying Parties see a different `iss` mid-session and cannot match it to the user they signed in.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Refresh Request for a scope that contains `openid` returns a new ID Token, built from the authentication stored with the Refresh Token. Its `iss` is the Issuer, as in every ID Token this provider signs. `TestRefreshedIDTokenKeepsTheOriginalAuthentication` refreshes after a second has passed and compares the two ID Tokens: `iss`, `sub`, `aud` and `auth_time` are unchanged, `iat` is the time of the refresh, there is no `nonce`, and the response has `Cache-Control: no-store`.

The captured passing exchange is `refreshed-id-token-iss`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The iss of the refreshed ID Token is the iss of the original. The sign-in between the first two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
