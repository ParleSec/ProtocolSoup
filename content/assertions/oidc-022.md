---
id: oidc-022
name: id_token_hint End-User not logged in means an error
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
  If the End-User identified by the ID Token is already logged in or is
  logged in as a result of the request (with the OP possibly evaluating
  other information beyond the ID Token in this decision), then the
  Authorization Server returns a positive response; otherwise, it MUST
  return an error, such as login_required.
summary: A request with id_token_hint succeeds only for the End-User that ID Token identifies. For anyone else the answer is an error.
aliases:
  - id_token_hint
  - login_required
  - hint about the End-User
---
## What this requires

Section 3.1.2.1: "If the End-User identified by the ID Token is already logged in or is logged in as a result of the request (with the OP possibly evaluating other information beyond the ID Token in this decision), then the Authorization Server returns a positive response; otherwise, it MUST return an error, such as login_required."

The hint is an ID Token the Client received earlier. If that End-User is logged in already, or logs in during the request, the response is positive. Otherwise the response is an error such as `login_required`.

## Why it exists

A Relying Party sends the hint, usually with `prompt=none`, to ask whether the person it knows is still signed in. Being told about a different person's session would sign the wrong account in to the Relying Party's existing local session.

## What non-compliance looks like

An OpenID Provider ignores `id_token_hint` and answers from whichever session the browser holds. On a shared computer the Relying Party silently swaps one user's page for another's identity.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It compares the `sub` of the hint with the End-User of the session, and with the End-User who signs in. A mismatch is answered with `login_required`, and the sign-in of the other End-User creates no session. `TestIDTokenHintForAnotherEndUserGetsNoTokens` passes one End-User's ID Token as `id_token_hint`. From that End-User's session the request gets a code. From another End-User's session with `prompt=none` it gets `login_required` and no code. When another End-User signs in on the page, the response is `login_required` with the `state`, no code, and no session is created.

The captured failing exchange is `id-token-hint-without-session`. The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, and passes it as id_token_hint in a new Authentication Request with prompt=none. The user agent holds no session, so the End-User the ID Token identifies is not logged in. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries login_required and the state of the request. There is no passing exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
