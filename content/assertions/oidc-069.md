---
id: oidc-069
name: Unsupported request_uri parameter returns request_uri_not_supported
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
    sections: ["6.2"]
assertion_text: >-
  Should an OP not support this parameter and an RP uses it, the OP MUST
  return the request_uri_not_supported error.
summary: An OpenID Provider that does not support the request_uri parameter answers a request that uses it with request_uri_not_supported.
aliases:
  - request_uri parameter
  - Request Object by reference
  - request_uri_not_supported
---
## What this requires

Section 6.2: "Should an OP not support this parameter and an RP uses it, the OP MUST return the request_uri_not_supported error."

`request_uri` points at a Request Object the server fetches. An OpenID Provider says whether it supports this with `request_uri_parameter_supported`.

## Why it exists

As with `request`, ignoring the parameter would mean processing a different request than the Client made. The named error tells the Client to send its parameters another way.

## What non-compliance looks like

An OpenID Provider silently drops `request_uri` and reports `invalid_request` for the parameters it then finds missing. The Client's developer cannot tell what went wrong.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider supports `request_uri` only where Dynamic Client Registration is enabled, and `request_uri_parameter_supported` says which applies to a deployment. Where it is not supported the answer is `request_uri_not_supported`. `TestAuthorizationRejectsRequestObject` sends `request` to a Client without registration for it, and `request_uri` to an OpenID Provider with Dynamic Client Registration off: the answers are 302 redirects with `request_not_supported` and `request_uri_not_supported`, each with the request's `state`.

There is no captured exchange. The deployed OpenID Provider supports the request_uri parameter and says so in its configuration, so it does not send this error.
