---
id: oidc-068
name: Unsupported request parameter returns request_not_supported
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - front-channel-redirect
  - signed-assertion
problem_domains:
  - authentication
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["6.1"]
assertion_text: >-
  Should an OP not support this parameter and an RP uses it, the OP MUST
  return the request_not_supported error.
summary: An OpenID Provider that does not support the request parameter answers a request that uses it with request_not_supported.
aliases:
  - request parameter
  - Request Object by value
  - request_not_supported
---
## What this requires

Section 6.1: "Should an OP not support this parameter and an RP uses it, the OP MUST return the request_not_supported error."

`request` carries the whole Authentication Request as a JWT, a Request Object. Support is optional, and an OpenID Provider without it says so in its configuration with `request_parameter_supported` false.

## Why it exists

A Client that signs its request does so for assurance. Section 16.20: "For instance, the max_age and acr_values provide more assurance about the nature of the authentication performed when delivered in signed requests." If the server ignored the JWT and used the plain parameters, that assurance would be lost without the Client knowing.

## What non-compliance looks like

An OpenID Provider ignores `request` and processes the query parameters. A Client that put `max_age=0` only inside the signed object gets a response from an old session.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider does not support `request`, publishes `request_parameter_supported` false, and answers a request that carries the parameter with `request_not_supported` at the Client's `redirect_uri`. `TestAuthorizationRejectsRequestObject` sends `request` to a Client without registration for it, and `request_uri` to an OpenID Provider with Dynamic Client Registration off: the answers are 302 redirects with `request_not_supported` and `request_uri_not_supported`, each with the request's `state`.

The captured failing exchange is `request-object-by-value`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a request parameter: a Request Object with the alg none that repeats the request's own parameters. This OpenID Provider's configuration says request_parameter_supported false. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries request_not_supported and the state of the request in the query. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
