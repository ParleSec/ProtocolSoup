---
id: oidc-020
name: max_age request returns auth_time
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
  - step-up-authentication
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  When max_age is used, the ID Token returned MUST include an auth_time
  Claim Value.
summary: An ID Token issued for a request that used max_age carries auth_time.
aliases:
  - max_age auth_time
  - auth_time required
  - time of authentication
---
## What this requires

Section 3.1.2.1: "When max_age is used, the ID Token returned MUST include an auth_time Claim Value."

The requirement is on the response. Enforcing `max_age` is half of it, and reporting the time is the other half.

## Why it exists

The Relying Party is told to check `auth_time` itself when it sends `max_age`. It can only do that if the Claim is there.

## What non-compliance looks like

An OpenID Provider enforces `max_age` at its sign-in page and omits `auth_time`. A Relying Party that follows the specification treats the missing Claim as a failed sign-in.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go`. This OpenID Provider puts `auth_time` in every ID Token, so a request with `max_age` always finds it. `TestAuthTimeIsReturnedWhenItIsRequested` requests `auth_time` three ways, with `max_age`, as an Essential Claim in `claims`, and not at all, and finds a numeric `auth_time` at the time of the sign-in in each ID Token.

The captured passing exchange is `max-age-returns-auth-time`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries max_age=3600. The ID Token in the Token Response carries auth_time. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
