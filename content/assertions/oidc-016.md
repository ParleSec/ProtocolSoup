---
id: oidc-016
name: prompt=login prompts the End-User for reauthentication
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  login The Authorization Server SHOULD prompt the End-User for
  reauthentication.
summary: With prompt=login the OpenID Provider asks the End-User to authenticate again, even when a session exists.
aliases:
  - prompt login
  - reauthentication
  - forced sign-in
---
## What this requires

Section 3.1.2.1: "login The Authorization Server SHOULD prompt the End-User for reauthentication."

The session is not enough for this request. The ID Token that follows carries the `auth_time` of the new authentication.

## Why it exists

A Relying Party asks for this before something sensitive, to know that the person at the keyboard now is the account holder and not someone who found an unlocked browser.

## What non-compliance looks like

An OpenID Provider treats `prompt=login` like any other request and completes it from the session. The Relying Party's confirmation step confirms nothing.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A request with `prompt=login` always gets the sign-in page. A session at this OpenID Provider is a cookie the user agent holds for 24 hours. The sign-in page is shown for every request unless the request carries `prompt=none` or a `max_age` the session satisfies. `TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser` gives the End-User a session and sends four requests from it. With a `max_age` the session satisfies, the request is completed with a code. With `prompt=login`, with `max_age=0`, and with a `max_age` shorter than the session's age, the sign-in page is shown again.

The captured passing exchange is `prompt-login`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=login. The OpenID Provider answers with its sign-in page, so the request was accepted. The conformance client holds no session at the OpenID Provider, so this exchange does not show an End-User who is already signed in being asked again. The Go test does. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
