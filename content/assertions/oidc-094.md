---
id: oidc-094
name: max_age is enforced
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
  OPs MUST support enforcing a maximum authentication age via the max_age
  parameter, as defined in Section 3.1.2.
summary: An OpenID Provider enforces max_age. A session older than the limit means the End-User authenticates again.
aliases:
  - max_age
  - maximum authentication age
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support enforcing a maximum authentication age via the max_age parameter, as defined in Section 3.1.2."

Section 15.1 makes the behaviour of Section 3.1.2.1 something every OpenID Provider has.

## Why it exists

A Relying Party's age limit is only as good as the provider that applies it. With `max_age` mandatory, a Relying Party can set one policy and rely on it everywhere.

## What non-compliance looks like

An OpenID Provider parses `max_age` and never compares it with anything. Sessions of any age satisfy every request.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It compares `max_age` with the time since the sign-in recorded in the session and shows the sign-in page when the limit is exceeded. `TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser` gives the End-User a session and sends four requests from it. With a `max_age` the session satisfies, the request is completed with a code. With `prompt=login`, with `max_age=0`, and with a `max_age` shorter than the session's age, the sign-in page is shown again. `TestAuthTimeIsReturnedWhenItIsRequested` requests `auth_time` three ways, with `max_age`, as an Essential Claim in `claims`, and not at all, and finds a numeric `auth_time` at the time of the sign-in in each ID Token.

There is no captured exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
