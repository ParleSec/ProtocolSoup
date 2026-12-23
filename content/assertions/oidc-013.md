---
id: oidc-013
name: Scope values that are not understood are ignored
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  Scope values used that are not understood by an implementation SHOULD be
  ignored.
summary: A scope value the OpenID Provider does not understand is ignored. The request goes ahead with the values it does.
aliases:
  - unknown scope value
  - scope values ignored
  - granted scope
---
## What this requires

Section 3.1.2.1: "Scope values used that are not understood by an implementation SHOULD be ignored."

The OpenID Provider drops the value and tells the Client what was granted in the `scope` member of the Token Response.

## Why it exists

Scope values are an extension point. A Relying Party written against several OpenID Providers asks for everything it could use, and each provider grants what it supports. If an unknown value were an error, every provider-specific scope would break the request everywhere else.

## What non-compliance looks like

An OpenID Provider answers `invalid_scope` for `scope=openid profile custom_scope`. A Relying Party that works with other providers cannot sign anyone in here until it is rebuilt.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It keeps the scope values the provider supports and that the Client may use, and leaves the rest out of the granted scope. `TestScopeValuesTheProviderDoesNotSupportAreIgnored` requests `openid` with a scope value the OpenID Provider does not support: the request completes, and the granted scope and the Access Token's scope leave the value out.

The captured passing exchange is `scope-value-not-understood`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries scope openid ps_scope_not_understood. The request is not refused, and the scope member of the Token Response does not include ps_scope_not_understood. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
