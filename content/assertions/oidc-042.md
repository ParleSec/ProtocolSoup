---
id: oidc-042
name: Implicit Flow request carries a nonce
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
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.2.2.1"]
assertion_text: >-
  nonce REQUIRED. String value used to associate a Client session with an
  ID Token, and to mitigate replay attacks.
summary: An Implicit Flow request carries a nonce. This OpenID Provider refuses one that does not.
aliases:
  - Implicit Flow nonce
  - nonce required
  - invalid_request
---
## What this requires

Section 3.2.2.1: "nonce REQUIRED. String value used to associate a Client session with an ID Token, and to mitigate replay attacks."

The sentence is addressed to the Relying Party. What ProtocolSoup shows is the other side: what its OpenID Provider does with a request that breaks it. It returns `invalid_request` in the fragment of the `redirect_uri`. The same holds for the hybrid response types that return an ID Token from the Authorization Endpoint.

## Why it exists

In the Implicit Flow the ID Token comes back through the browser, where it can be captured and replayed. The nonce is the Client's only way to tell a response to its own request from a token someone pasted in.

## What non-compliance looks like

A single-page application sends `response_type=id_token` with no `nonce`. At a provider that allows it, an ID Token copied from one browser can be injected into another and the application accepts it.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. For a response type that returns an ID Token from the Authorization Endpoint it requires `nonce` and answers `invalid_request` without it. `TestAuthorizeIDTokenWithoutNonceRedirectsInvalidRequest` sends `response_type=id_token` with no `nonce` and gets a 302 whose fragment carries `invalid_request`.

The captured passing exchange is `implicit-request-with-nonce`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type id_token and a nonce. The OpenID Provider answers with its sign-in page, so the request was accepted. The captured failing exchange is `implicit-without-nonce`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type id_token and no nonce. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request in the fragment.
