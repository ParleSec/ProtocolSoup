---
id: oidc-066
name: Essential acr that cannot be met is a failed authentication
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
  If this is an Essential Claim and the requirement cannot be met, then
  the Authorization Server MUST treat that outcome as a failed
  authentication attempt.
summary: When an Essential acr request cannot be met, the authentication has failed. The Client gets an error and no tokens.
aliases:
  - essential acr not met
  - failed authentication
  - access_denied
---
## What this requires

Section 5.5.1.1: "If this is an Essential Claim and the requirement cannot be met, then the Authorization Server MUST treat that outcome as a failed authentication attempt."

`acr` is one of the Claims whose own description overrides the general rule that an unavailable Essential Claim is not an error.

## Why it exists

The Client said it cannot proceed without this level of authentication. Returning tokens anyway leaves the decision to code that may not check, and the failure mode there is a sensitive action performed on a weak sign-in.

## What non-compliance looks like

An OpenID Provider that only does passwords accepts an Essential request for a hardware-key class and returns tokens without `acr`. The Client's step-up check passes on the mere presence of an ID Token.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider performs one Authentication Context Class, password sign-in, and lists it in `acr_values_supported`. An Essential request for other classes only is answered, after the sign-in, with `access_denied` and the `state` of the request at the Client's `redirect_uri`. `TestEssentialACRThatCannotBeMetFailsTheAuthentication` requests `acr` for the ID Token as an Essential Claim. With values the OpenID Provider does not perform, the response is a 302 with `access_denied`, the `state` and no code. With its own class among the values, the ID Token carries that class.

The captured failing exchange is `essential-acr-not-performed`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter that requests acr for the ID Token as an Essential Claim with the value urn:example:acr:hardware-key, an Authentication Context Class this OpenID Provider does not perform. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries access_denied and the state of the request in the query. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
