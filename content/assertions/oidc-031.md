---
id: oidc-031
name: prompt=none without an authenticated End-User returns an error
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
  none. In this case, the Authorization Server MUST return an error if an
  End-User is not already Authenticated or could not be silently
  Authenticated.
summary: A request with prompt=none is answered with an error when the End-User is not authenticated already.
aliases:
  - prompt none error
  - login_required
  - silent authentication failed
---
## What this requires

Section 3.1.2.3: "The Authentication Request contains the prompt parameter with the value none. In this case, the Authorization Server MUST return an error if an End-User is not already Authenticated or could not be silently Authenticated."

No page means no way to authenticate. The error goes to the Client's `redirect_uri`, with the `state` of the request, so the Client learns the outcome.

## Why it exists

The Relying Party needs an answer either way. `login_required` tells it to start an ordinary sign-in. A page, or no response, tells it nothing.

## What non-compliance looks like

An OpenID Provider answers a `prompt=none` request without a session by showing its sign-in page in the hidden frame. The Relying Party never learns the End-User is signed out.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. Without a session, a request with `prompt=none` is answered with a 302 redirect that carries `login_required`. `TestPromptNoneNeverShowsAPage` sends `prompt=none` with and without a session. With one the response is a redirect that carries a code, without one it is a redirect that carries `login_required`, and neither response is a page. `TestAuthorizePromptNoneWithoutSessionReturnsLoginRequired` sends `prompt=none` with no session and gets a 302 that carries `login_required`.

The captured failing exchange is `prompt-none-without-session`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=none and no session at the OpenID Provider. No page is shown. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries login_required and the state of the request in the query. There is no passing exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
