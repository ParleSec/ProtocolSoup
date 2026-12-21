---
id: oidc-096
name: Redirect to the Redirection URI is not a 307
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["16.22"]
assertion_text: >-
  Therefore, HTTP 307 redirects MUST NOT be used when redirecting to the
  Redirection URI.
summary: The redirect that sends the user agent back to the Client's redirect_uri is never a 307.
aliases:
  - HTTP 307
  - redirect status code
  - credential leak
---
## What this requires

Section 16.22: "Therefore, HTTP 307 redirects MUST NOT be used when redirecting to the Redirection URI."

A 302 or a 303 makes the browser fetch the `redirect_uri` with GET. A 307 makes it repeat the request it just made, method and body included.

## Why it exists

The request the browser just made is usually the sign-in form. Section 16.22: "HTTP 307 redirects send a POST request to the party being redirected to that contains all the form data from the previous request. This can leak credentials intended for the OpenID Provider to the Relying Party."

## What non-compliance looks like

An OpenID Provider answers its sign-in form POST with 307 to the Client's callback. The browser posts the username and password to the Relying Party.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. Every redirect it sends to a `redirect_uri`, with a code, with tokens or with an error, is a 302. `TestCodeFlowAuthorizationResponseIsAQueryRedirectThatIsNotA307` signs in and reads the redirect that carries the code: its status is not 307, and `code` and `state` are in the query component of the `redirect_uri`, with no fragment.

The captured failing exchange is `scope-without-openid`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with scope profile and no openid scope value. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_scope and the state of the request in the query. There is no passing exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message. The error response shows the status code of a redirect to the Redirection URI without one.
