---
id: oidc-035
name: Error response returns the state of the request
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
related_concepts:
  - id-token
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.6"]
assertion_text: >-
  state OAuth 2.0 state value. REQUIRED if the Authorization Request
  included the state parameter. Set to the value received from the Client.
summary: An Authentication Error Response carries the state of the request, unchanged.
aliases:
  - state in error response
  - error response state
  - CSRF state
---
## What this requires

Section 3.1.2.6: "state OAuth 2.0 state value. REQUIRED if the Authorization Request included the state parameter. Set to the value received from the Client."

If the request had a `state`, the error response has the same one, next to `error`. A request without `state` gets an error response without it.

## Why it exists

The Client uses `state` to find which of its pending requests a response belongs to, and to reject responses it never asked for. An error without `state` cannot be matched, so the Client either drops it, leaving the user on a blank callback, or accepts unsolicited errors.

## What non-compliance looks like

An OpenID Provider echoes `state` with a code and forgets it on errors. When the End-User cancels, the Relying Party cannot tell which sign-in was cancelled and shows a generic failure.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. Every error response it sends to a `redirect_uri` is built in one place, which adds `error`, the `state` of the request and `iss`. `TestLoginCancelReturnsAccessDenied` opens a request, finds the Cancel control on the sign-in page in a form of its own, posts it, and gets a 302 to the `redirect_uri` with `access_denied` and the request's `state`. `TestEssentialACRThatCannotBeMetFailsTheAuthentication` requests `acr` for the ID Token as an Essential Claim. With values the OpenID Provider does not perform, the response is a 302 with `access_denied`, the `state` and no code. With its own class among the values, the ID Token carries that class.

The captured failing exchange is `scope-without-openid`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with scope profile and no openid scope value. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_scope and the state of the request in the query. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
