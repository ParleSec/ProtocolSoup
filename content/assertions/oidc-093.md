---
id: oidc-093
name: auth_time is returned when requested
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
    sections: ["15.1"]
assertion_text: >-
  OPs MUST support returning the time at which the End-User authenticated
  via the auth_time Claim, when requested, as defined in Section 2.
summary: An OpenID Provider can report when the End-User authenticated, in auth_time, whenever a Client asks.
aliases:
  - auth_time
  - time of authentication
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support returning the time at which the End-User authenticated via the auth_time Claim, when requested, as defined in Section 2."

Asking means sending `max_age` or requesting `auth_time` as an Essential Claim. An OpenID Provider that cannot produce the Claim cannot serve those requests.

## Why it exists

Limits on authentication age are a Relying Party's own policy. They can be enforced against any provider only if every provider can report the time.

## What non-compliance looks like

An OpenID Provider keeps sessions without recording when they began. It has no `auth_time` to give, and Relying Parties that require it cannot use the provider.

## How ProtocolSoup tests it

The session records the time of the sign-in, and `internal/crypto/jwt.go` writes it as `auth_time` into every ID Token. `TestAuthTimeIsReturnedWhenItIsRequested` requests `auth_time` three ways, with `max_age`, as an Essential Claim in `claims`, and not at all, and finds a numeric `auth_time` at the time of the sign-in in each ID Token.

The captured passing exchange is `essential-auth-time`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries a claims parameter that requests auth_time for the ID Token as an Essential Claim. The ID Token in the Token Response carries auth_time. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
