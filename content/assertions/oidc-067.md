---
id: oidc-067
name: Voluntary acr that cannot be provided returns the current acr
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.5.1.1"]
assertion_text: >-
  If the Claim is not Essential and a requested value cannot be provided,
  the Authorization Server SHOULD return the session's current acr as the
  value of the acr Claim.
summary: When a Voluntary acr request cannot be satisfied, the ID Token carries the acr of the authentication that took place.
aliases:
  - voluntary acr
  - acr_values
  - current acr
---
## What this requires

Section 5.5.1.1: "If the Claim is not Essential and a requested value cannot be provided, the Authorization Server SHOULD return the session's current acr as the value of the acr Claim."

A request made with `acr_values`, or with `claims` and no `essential`, is a preference. The sign-in goes ahead, and the token reports what was done.

## Why it exists

The Client asked for something and has to be told what it got. With the session's `acr` in the token it can decide for itself whether that is enough. Without the Claim it cannot tell a provider that honoured the request from one that ignored it.

## What non-compliance looks like

An OpenID Provider echoes the requested value into `acr` without having performed that class of authentication. The Client believes a stronger sign-in happened than did.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider performs one Authentication Context Class, password sign-in, and lists it in `acr_values_supported`. A Voluntary request for another class is completed, and the ID Token's `acr` is the class of the sign-in. `TestVoluntaryACRThatCannotBeProvidedReturnsTheSessionsACR` requests an `acr` value the OpenID Provider does not perform as a Voluntary Claim, and with `acr_values`: both complete, and the ID Token's `acr` is the class of the authentication that took place. `TestEssentialACRThatCannotBeMetFailsTheAuthentication` requests `acr` for the ID Token as an Essential Claim. With values the OpenID Provider does not perform, the response is a 302 with `access_denied`, the `state` and no code. With its own class among the values, the ID Token carries that class.

The captured passing exchange is `voluntary-acr-not-performed`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries a claims parameter that requests acr for the ID Token as a Voluntary Claim with the value urn:example:acr:hardware-key, an Authentication Context Class this OpenID Provider does not perform. The request is not refused, and the ID Token's acr is the class of the authentication that took place. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
