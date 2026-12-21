---
id: oidc-011
name: Authorization Endpoint supports GET and POST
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
    sections: ["3.1.2.1"]
assertion_text: >-
  Authorization Servers MUST support the use of the HTTP GET and POST
  methods defined in RFC 7231 [RFC7231] at the Authorization Endpoint.
summary: The Authorization Endpoint accepts an Authentication Request by GET, with the parameters in the query, and by POST, with the parameters in the body.
aliases:
  - Authorization Endpoint methods
  - Authentication Request by POST
  - GET and POST
---
## What this requires

Section 3.1.2.1: "Authorization Servers MUST support the use of the HTTP GET and POST methods defined in RFC 7231 [RFC7231] at the Authorization Endpoint."

By GET the parameters are in the query string. By POST they are in the request body as `application/x-www-form-urlencoded`. The request means the same either way.

## Why it exists

A Relying Party chooses the method. POST keeps a long request, one with a large `claims` parameter for instance, out of URL length limits, and keeps the parameters out of the address bar and the browser history.

## What non-compliance looks like

An OpenID Provider routes every POST to its Authorization Endpoint into its own sign-in form handler. A Relying Party that posts the Authentication Request gets the OpenID Provider's form error.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A POST that carries a `login_request_id` is the sign-in form of this OpenID Provider's own page. Any other POST is read as an Authentication Request. `TestAuthorizationEndpointAcceptsPost` sends the Authentication Request by POST with its parameters in the body and gets the sign-in page, not the sign-in form's own error. `TestAuthorizePublicClientWithPKCEReachesLogin` sends a public Client's request by GET with a PKCE `code_challenge` and gets the sign-in page.

The captured passing exchange is `authentication-request-by-post`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint by POST, with the parameters form-encoded in the body. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
