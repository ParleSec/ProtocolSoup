---
id: oidc-030
name: prompt=login reauthenticates an authenticated End-User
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
    sections: ["3.1.2.3"]
assertion_text: >-
  The Authentication Request contains the prompt parameter with the value
  login. In this case, the Authorization Server MUST reauthenticate the
  End-User even if the End-User is already authenticated.
summary: A request with prompt=login is answered only after the End-User has authenticated again, session or not.
aliases:
  - prompt login reauthenticate
  - reauthentication
  - already authenticated
---
## What this requires

Section 3.1.2.3: "The Authentication Request contains the prompt parameter with the value login. In this case, the Authorization Server MUST reauthenticate the End-User even if the End-User is already authenticated."

This is the processing rule behind the `login` value. Section 3.1.2.1 says the server should prompt, and this sentence says the existing authentication does not count.

## Why it exists

The Relying Party is asking a question about the present moment. An answer taken from a session describes a sign-in that happened earlier, possibly by someone else at the same browser.

## What non-compliance looks like

An OpenID Provider shows a one-click continue page for `prompt=login` when a session exists. Anyone at the unlocked browser passes the Relying Party's reauthentication step.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A request with `prompt=login` gets the sign-in page, where the End-User enters credentials again, whatever session the user agent holds. `TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser` gives the End-User a session and sends four requests from it. With a `max_age` the session satisfies, the request is completed with a code. With `prompt=login`, with `max_age=0`, and with a `max_age` shorter than the session's age, the sign-in page is shown again.

There is no captured exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
