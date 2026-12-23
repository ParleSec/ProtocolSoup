---
id: oidc-065
name: Essential acr request returns a matching acr
protocols:
  - oidc
use_cases:
  - step-up-authentication
  - user-login-via-own-idp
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
    sections: ["5.5.1.1"]
assertion_text: >-
  If the acr Claim is requested as an Essential Claim for the ID Token
  with a value or values parameter requesting specific Authentication
  Context Class Reference values and the implementation supports the
  claims parameter, the Authorization Server MUST return an acr Claim
  Value that matches one of the requested values.
summary: When a Client requests acr as an Essential Claim with specific values, the ID Token it gets back carries one of those values.
aliases:
  - essential acr
  - Authentication Context Class Reference
  - claims parameter acr
---
## What this requires

Section 5.5.1.1: "If the acr Claim is requested as an Essential Claim for the ID Token with a value or values parameter requesting specific Authentication Context Class Reference values and the implementation supports the claims parameter, the Authorization Server MUST return an acr Claim Value that matches one of the requested values."

The request is made with the `claims` parameter: `acr` under `id_token`, with `essential` true and a `value` or `values`. A positive response then always has a matching `acr`.

## Why it exists

`acr` says how the End-User was authenticated. A Client that marks it essential, before a high-value action for instance, is stating a requirement. Tokens with a weaker `acr` would give it an authentication it explicitly said was not enough.

## What non-compliance looks like

An OpenID Provider returns its usual `acr` whatever was requested. A Client that asked for a multi-factor class as essential receives a password-only authentication and, unless it re-checks the Claim, accepts it.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider performs one Authentication Context Class, password sign-in, and lists it in `acr_values_supported`. An Essential request that includes that class is completed, and the ID Token's `acr` is the class. `TestEssentialACRThatCannotBeMetFailsTheAuthentication` requests `acr` for the ID Token as an Essential Claim. With values the OpenID Provider does not perform, the response is a 302 with `access_denied`, the `state` and no code. With its own class among the values, the ID Token carries that class.

The captured passing exchange is `essential-acr-returned`. The conformance client reads acr_values_supported from the OpenID Provider's configuration, without recording it, and sends public-app's Authentication Request with a claims parameter that requests acr for the ID Token as an Essential Claim with that value. It signs in as a demo user and redeems the Authorization Code. The ID Token's acr is the requested value. The sign-in between the two requests is not recorded. The captured failing exchange is `essential-acr-not-performed`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter that requests acr for the ID Token as an Essential Claim with the value urn:example:acr:hardware-key, an Authentication Context Class this OpenID Provider does not perform. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries access_denied and the state of the request in the query.
