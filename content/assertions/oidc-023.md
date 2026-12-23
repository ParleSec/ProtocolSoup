---
id: oidc-023
name: OAuth 2.0 parameters are validated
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
    sections: ["3.1.2.2"]
assertion_text: >-
  The Authorization Server MUST validate all the OAuth 2.0 parameters
  according to the OAuth 2.0 specification.
summary: The OpenID Provider applies every OAuth 2.0 check to an Authentication Request, among them the Client, the redirect_uri and the response type.
aliases:
  - OAuth 2.0 parameter validation
  - unsupported_response_type
  - unauthorized client
---
## What this requires

Section 3.1.2.2: "The Authorization Server MUST validate all the OAuth 2.0 parameters according to the OAuth 2.0 specification."

OpenID Connect adds to OAuth 2.0 and removes nothing. `response_type`, `client_id`, `redirect_uri`, `scope` and `state` are checked as RFC 6749 says, and the errors are the ones RFC 6749 defines.

## Why it exists

An Authentication Request is an OAuth 2.0 authorization request. Every protection OAuth 2.0 gives, a known Client, a registered `redirect_uri`, a response type the Client may use, has to hold or the layer on top is built on nothing.

## What non-compliance looks like

An OpenID Provider checks the OpenID Connect parameters and skips the OAuth 2.0 ones. A request with an unknown `client_id` reaches the sign-in page, and the End-User signs in for a Client nobody registered.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The Client and the `redirect_uri` are checked first and failures there are shown on an error page. Later failures, an unsupported `response_type` for one, go to the `redirect_uri` as an error response. `TestAuthorizeUnsupportedResponseTypeRedirects` sends `response_type=weird` and gets a 302 to the `redirect_uri` with `unsupported_response_type`. `TestAuthorizeUnknownClientIsNotRedirected` sends a request with a `client_id` that is not registered and gets 400 with no `Location` header.

The captured passing exchange is `authentication-request`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type code, the client_id, a registered redirect_uri, scope openid, state, nonce and a PKCE code_challenge. The OpenID Provider answers with its sign-in page, so the request was accepted. There are two captured failing exchanges. In `unsupported-response-type`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with the response_type value weird, which OAuth 2.0 and OpenID Connect do not define. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries unsupported_response_type and the state of the request in the query. In `unknown-client`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a client_id no Client is registered under. The OpenID Provider answers 400 with an error page and no redirect.
