---
id: oidc-081
name: offline_access ignored when no Authorization Code is returned
protocols:
  - oidc
use_cases:
  - token-refresh
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authorization
  - session-management
related_concepts:
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["11"]
assertion_text: >-
  Upon receipt of a scope parameter containing the offline_access value,
  the Authorization Server: [...] MUST ignore the offline_access request
  unless the Client is using a response_type value that would result in an
  Authorization Code being returned,
summary: An offline_access request is ignored unless the response type returns an Authorization Code.
aliases:
  - offline_access response type
  - Implicit Flow offline access
  - scope ignored
---
## What this requires

Section 11: "Upon receipt of a scope parameter containing the offline_access value, the Authorization Server:" [...] "MUST ignore the offline_access request unless the Client is using a response_type value that would result in an Authorization Code being returned,"

Refresh Tokens are issued by the Token Endpoint in exchange for a code. A response type with no code has no step at which one could be issued, and the request for one is dropped.

## Why it exists

Section 17.4: "Therefore, this specification mandates ignoring the offline access request when the Access Token is transmitted through the User Agent." A long-lived credential has no place in a flow whose tokens pass through the browser.

## What non-compliance looks like

An OpenID Provider returns a Refresh Token in the fragment for `response_type=id_token token` with `offline_access`. A token meant to last for weeks sits in the browser history.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. For `id_token` and `id_token token` it removes `offline_access` from the granted scope. For the hybrid response types, which return a code, it applies the consent rule. `TestOfflineAccessNeedsConsentOnARequestThatReturnsACode` runs four cases of `scope=openid offline_access`: without `prompt=consent` the granted scope is `openid`, with it the scope keeps `offline_access`, with a response type that returns no code the value is ignored, and with a hybrid response type that returns a code it is kept.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
