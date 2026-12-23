---
id: oidc-012
name: Authentication Request carries the openid scope value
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
    sections: ["3.1.2.1"]
assertion_text: >-
  scope REQUIRED. OpenID Connect requests MUST contain the openid scope
  value.
summary: An OpenID Connect request has openid in its scope. Without it the request is plain OAuth 2.0, and this OpenID Provider refuses it at the OpenID Connect endpoint.
aliases:
  - openid scope
  - scope parameter
  - invalid_scope
---
## What this requires

Section 3.1.2.1: "scope REQUIRED. OpenID Connect requests MUST contain the openid scope value."

The sentence is addressed to the Relying Party. What ProtocolSoup shows is the other side: what its OpenID Provider does with a request that breaks it. The specification leaves the behaviour open when `openid` is absent. This OpenID Provider returns `invalid_scope` to the Client's `redirect_uri`.

## Why it exists

`openid` is the switch between an authorization request and an authentication request. It is what tells the server to issue an ID Token. A server that treated a request without it as OpenID Connect would hand ID Tokens to Clients that asked only for API access.

## What non-compliance looks like

A Relying Party sends `scope=profile email` and expects an ID Token. At a server that follows OAuth 2.0 it gets an Access Token and nothing that says who signed in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It checks `scope` for `openid` after the Client and the `redirect_uri` are known, so the error goes to the Client. `TestAuthorizeMissingOpenIDScopeRedirectsInvalidScope` sends a request whose `scope` has no `openid` and gets a 302 to the `redirect_uri` with `invalid_scope` and the request's `state`.

The captured passing exchange is `authentication-request`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type code, the client_id, a registered redirect_uri, scope openid, state, nonce and a PKCE code_challenge. The OpenID Provider answers with its sign-in page, so the request was accepted. The captured failing exchange is `scope-without-openid`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with scope profile and no openid scope value. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_scope and the state of the request in the query.
