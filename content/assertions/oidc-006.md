---
id: oidc-006
name: auth_time present when max_age or an Essential auth_time is requested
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
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  When a max_age request is made or when auth_time is requested as an
  Essential Claim, then this Claim is REQUIRED; otherwise, its inclusion
  is OPTIONAL.
summary: An ID Token carries auth_time whenever the request used max_age or asked for auth_time as an Essential Claim.
aliases:
  - auth_time claim
  - time of authentication
  - max_age and auth_time
---
## What this requires

Section 2: "When a max_age request is made or when auth_time is requested as an Essential Claim, then this Claim is REQUIRED; otherwise, its inclusion is OPTIONAL."

`auth_time` is when the End-User last authenticated, which may be long before the token was issued. A Relying Party that sends `max_age`, or requests `auth_time` as Essential through the `claims` parameter, is owed the Claim.

## Why it exists

A Relying Party that asks for a recent authentication has to check that it got one. Without `auth_time` it could only trust that the OpenID Provider enforced `max_age`, and a response from a session that is hours old would look the same as one from a fresh sign-in.

## What non-compliance looks like

An OpenID Provider honours `max_age` by showing its sign-in page but leaves `auth_time` out of the ID Token. A Relying Party that validates the response, as it must, rejects the sign-in.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. This OpenID Provider puts `auth_time` in every ID Token, requested or not: it is the time of the sign-in that created the session. `TestAuthTimeIsReturnedWhenItIsRequested` requests `auth_time` three ways, with `max_age`, as an Essential Claim in `claims`, and not at all, and finds a numeric `auth_time` at the time of the sign-in in each ID Token.

The captured passing exchange is `max-age-returns-auth-time`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries max_age=3600. The ID Token in the Token Response carries auth_time. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
