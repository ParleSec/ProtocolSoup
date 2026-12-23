---
id: oidc-019
name: max_age exceeded means active re-authentication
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
  If the elapsed time is greater than this value, the OP MUST attempt to
  actively re-authenticate the End-User.
summary: When more time has passed since the End-User authenticated than max_age allows, the OpenID Provider authenticates them again.
aliases:
  - max_age
  - Maximum Authentication Age
  - re-authentication
---
## What this requires

Section 3.1.2.1: "If the elapsed time is greater than this value, the OP MUST attempt to actively re-authenticate the End-User."

`max_age` is in seconds. The OpenID Provider compares it with the age of the End-User's last active authentication, not with the age of the request.

## Why it exists

A Relying Party sets its own limit on how old an authentication it will rely on. A bank may accept a session of five minutes where a forum accepts one of a week, and both use the same OpenID Provider.

## What non-compliance looks like

An OpenID Provider ignores `max_age` and completes the request from a session that is days old. The Relying Party, if it checks `auth_time`, rejects every response, and if it does not, relies on a stale authentication.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The session records when the End-User signed in. A request whose `max_age` is smaller than the time since then gets the sign-in page, and `max_age=0` always does. `TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser` gives the End-User a session and sends four requests from it. With a `max_age` the session satisfies, the request is completed with a code. With `prompt=login`, with `max_age=0`, and with a `max_age` shorter than the session's age, the sign-in page is shown again.

There is no captured exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
