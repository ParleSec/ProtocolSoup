---
id: oidc-014
name: redirect_uri exactly matches a registered Redirection URI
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
  redirect_uri REQUIRED. Redirection URI to which the response will be
  sent. This URI MUST exactly match one of the Redirection URI values for
  the Client pre-registered at the OpenID Provider, with the matching
  performed as described in Section 6.2.1 of [RFC3986] (Simple String
  Comparison).
summary: The redirect_uri of a request is compared character by character with the Redirection URIs the Client registered. Anything else is refused.
aliases:
  - redirect_uri exact match
  - Simple String Comparison
  - registered Redirection URI
---
## What this requires

Section 3.1.2.1: "redirect_uri REQUIRED. Redirection URI to which the response will be sent. This URI MUST exactly match one of the Redirection URI values for the Client pre-registered at the OpenID Provider, with the matching performed as described in Section 6.2.1 of [RFC3986] (Simple String Comparison)."

Simple String Comparison means no normalisation: no case folding, no default port, no trailing slash added or removed, no prefix or wildcard match.

## Why it exists

The `redirect_uri` is where the Authorization Code and the tokens are sent. Any looseness in the comparison is an address an attacker can register or reach, an open redirector on the Client's site for instance, and from there the response is theirs.

## What non-compliance looks like

An OpenID Provider accepts any `redirect_uri` that starts with a registered value. An attacker appends a path that redirects onward and receives the Authorization Code.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The value is compared with the Client's registered Redirection URIs as a string, before anything is shown or redirected. `TestAuthorizeUnregisteredRedirectURIIsNotRedirected` sends a request whose `redirect_uri` is not one the Client registered and gets 400 with no `Location` header.

The captured passing exchange is `authentication-request`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with response_type code, the client_id, a registered redirect_uri, scope openid, state, nonce and a PKCE code_challenge. The OpenID Provider answers with its sign-in page, so the request was accepted. The captured failing exchange is `redirect-uri-not-registered`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a redirect_uri that is the registered value with a path segment added. The OpenID Provider answers 400 with an error page and sends nothing to that URI.
