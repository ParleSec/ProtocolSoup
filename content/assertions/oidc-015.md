---
id: oidc-015
name: prompt=none shows no user interface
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  none The Authorization Server MUST NOT display any authentication or
  consent user interface pages.
summary: With prompt=none the OpenID Provider shows no page at all. It answers with a redirect, a success or an error.
aliases:
  - prompt none
  - silent authentication
  - login_required
---
## What this requires

Section 3.1.2.1: "none The Authorization Server MUST NOT display any authentication or consent user interface pages."

If the request cannot be completed without asking the End-User something, the answer is an error such as `login_required`, `interaction_required` or `consent_required`, sent to the Client's `redirect_uri`.

## Why it exists

A Relying Party uses `prompt=none` to check for a session without the End-User noticing, often in a hidden frame. A sign-in page rendered there is invisible, never completed, and leaves the Relying Party waiting for a response that does not come.

## What non-compliance looks like

An OpenID Provider ignores `prompt=none` and shows its sign-in page. A single-page application's silent check hangs in a hidden frame until it times out.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A request with `prompt=none` is completed from the session if there is one, and otherwise answered with `login_required`. A session at this OpenID Provider is a cookie the user agent holds for 24 hours. The sign-in page is shown for every request unless the request carries `prompt=none` or a `max_age` the session satisfies. `TestPromptNoneNeverShowsAPage` sends `prompt=none` with and without a session. With one the response is a redirect that carries a code, without one it is a redirect that carries `login_required`, and neither response is a page. `TestAuthorizePromptNoneWithoutSessionReturnsLoginRequired` sends `prompt=none` with no session and gets a 302 that carries `login_required`.

The captured failing exchange is `prompt-none-without-session`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=none and no session at the OpenID Provider. No page is shown. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries login_required and the state of the request in the query. There is no passing exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
