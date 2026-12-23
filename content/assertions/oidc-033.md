---
id: oidc-033
name: Code flow response parameters are in the query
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.5"]
assertion_text: >-
  When using the Authorization Code Flow, the Authorization Response MUST
  return the parameters defined in Section 4.1.2 of OAuth 2.0 [RFC6749] by
  adding them as query parameters to the redirect_uri specified in the
  Authorization Request using the application/x-www-form-urlencoded
  format, unless a different Response Mode was specified.
summary: In the Authorization Code Flow the code and state come back as query parameters of the redirect_uri.
aliases:
  - Authorization Response
  - code in the query
  - response_mode query
---
## What this requires

Section 3.1.2.5: "When using the Authorization Code Flow, the Authorization Response MUST return the parameters defined in Section 4.1.2 of OAuth 2.0 [RFC6749] by adding them as query parameters to the redirect_uri specified in the Authorization Request using the application/x-www-form-urlencoded format, unless a different Response Mode was specified."

The parameters are added to whatever query the registered `redirect_uri` already has, in `application/x-www-form-urlencoded` form. A Client that asks for another Response Mode with `response_mode` gets that one.

## Why it exists

A code in the query reaches the Client's server with the request, which is where a confidential Client redeems it. The fragment never leaves the browser. Each flow has one default place so that a Client knows where to look.

## What non-compliance looks like

An OpenID Provider returns the code in the fragment for `response_type=code`. A server-side Relying Party receives a callback with no parameters and cannot finish the sign-in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. After the sign-in it answers `response_type=code` with a 302 redirect whose `Location` is the `redirect_uri` with `code`, `state` and `iss` in the query. `TestCodeFlowAuthorizationResponseIsAQueryRedirectThatIsNotA307` signs in and reads the redirect that carries the code: its status is not 307, and `code` and `state` are in the query component of the `redirect_uri`, with no fragment.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
