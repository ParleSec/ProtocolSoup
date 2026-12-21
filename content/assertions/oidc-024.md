---
id: oidc-024
name: REQUIRED parameters are present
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
  The Authorization Server MUST verify that all the REQUIRED parameters
  are present and their usage conforms to this specification.
summary: The OpenID Provider checks that every REQUIRED parameter is present and used as OpenID Connect defines it.
aliases:
  - required parameters
  - invalid_request
  - missing nonce
---
## What this requires

Section 3.1.2.2: "The Authorization Server MUST verify that all the REQUIRED parameters are present and their usage conforms to this specification."

Which parameters are REQUIRED depends on the flow. `scope`, `response_type`, `client_id` and `redirect_uri` always are. `nonce` is as well when the response type returns an ID Token from the Authorization Endpoint.

## Why it exists

A missing parameter is a Relying Party bug, and often a security one: a request without `nonce` in the Implicit Flow has no replay protection. Refusing the request is how the Relying Party's developer finds out before the application ships.

## What non-compliance looks like

An OpenID Provider fills in defaults for parameters the Client left out. An Implicit Flow Client that never sends `nonce` works, and its ID Tokens can be replayed.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A request with no `client_id` is answered with an error page. A request with no `openid` scope value, or an Implicit Flow request with no `nonce`, is answered with an error response at the `redirect_uri`. `TestAuthorizeMissingClientIDIsNotRedirected` sends a request with no `client_id` and gets 400 with no `Location` header. `TestAuthorizeIDTokenWithoutNonceRedirectsInvalidRequest` sends `response_type=id_token` with no `nonce` and gets a 302 whose fragment carries `invalid_request`. `TestAuthorizeMissingOpenIDScopeRedirectsInvalidScope` sends a request whose `scope` has no `openid` and gets a 302 to the `redirect_uri` with `invalid_scope` and the request's `state`.

The captured passing exchange is `authentication-request`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type code, the client_id, a registered redirect_uri, scope openid, state, nonce and a PKCE code_challenge. The OpenID Provider answers with its sign-in page, so the request was accepted. There are two captured failing exchanges. In `no-client-id`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, without the client_id parameter. The OpenID Provider answers 400 with an error page and no redirect. In `implicit-without-nonce`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type id_token and no nonce. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request in the fragment.
