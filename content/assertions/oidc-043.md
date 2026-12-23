---
id: oidc-043
name: Implicit Flow error response is in the fragment
protocols:
  - oidc
use_cases:
  - single-page-app-login
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - user-agent
  - public-client
patterns:
  - front-channel-redirect
  - nonce-bound
problem_domains:
  - authentication
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.2.2.6"]
assertion_text: >-
  Whenever Error Response parameters are returned, such as when End-User
  denies the authorization or the End-User authentication fails, the
  Authorization Server MUST return the error Authorization Response in the
  fragment component of the Redirection URI, as defined in Section 4.2.2.1
  of OAuth 2.0 [RFC6749] and OAuth 2.0 Multiple Response Type Encoding
  Practices [OAuth.Responses], unless a different Response Mode was
  specified.
summary: In the Implicit Flow an error comes back in the fragment of the redirect_uri, the same place a success would.
aliases:
  - Implicit Flow error response
  - error in fragment
  - response_mode fragment
---
## What this requires

Section 3.2.2.6: "Whenever Error Response parameters are returned, such as when End-User denies the authorization or the End-User authentication fails, the Authorization Server MUST return the error Authorization Response in the fragment component of the Redirection URI, as defined in Section 4.2.2.1 of OAuth 2.0 [RFC6749] and OAuth 2.0 Multiple Response Type Encoding Practices [OAuth.Responses], unless a different Response Mode was specified."

The default Response Mode for these response types is `fragment`, for errors as much as for tokens. A Client that asked for another Response Mode gets that one.

## Why it exists

An Implicit Flow Client is code running in the browser that reads `location.hash`. An error in the query is somewhere it does not look, and somewhere that is sent to the web server and written to its logs.

## What non-compliance looks like

An OpenID Provider returns Implicit Flow tokens in the fragment and errors in the query. A single-page application sees an empty fragment and shows nothing when the End-User cancels.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. An error for `id_token` or `id_token token` is a 302 redirect with `error` and `state` in the fragment of the `redirect_uri`. `TestAuthorizeIDTokenWithoutNonceRedirectsInvalidRequest` sends `response_type=id_token` with no `nonce` and gets a 302 whose fragment carries `invalid_request`. `TestBuildErrorRedirectQueryAndFragment` builds an error redirect in each response mode and checks the parameters land in the query for one and in the fragment for the other.

The captured failing exchange is `implicit-without-nonce`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type id_token and no nonce. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request in the fragment. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
