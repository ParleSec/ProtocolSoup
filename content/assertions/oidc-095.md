---
id: oidc-095
name: acr_values parameter is supported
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
    sections: ["15.1"]
assertion_text: >-
  OPs MUST support requests for specific Authentication Context Class
  Reference values via the acr_values parameter, as defined in Section
  3.1.2.
summary: An OpenID Provider accepts acr_values. At the least, a request that uses it is not refused.
aliases:
  - acr_values
  - Authentication Context Class Reference
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support requests for specific Authentication Context Class Reference values via the acr_values parameter, as defined in Section 3.1.2."

`acr_values` is a space-separated list of preferred classes, a Voluntary request. Section 15.1 says how little this asks, in a note to the sentence on `display`: "Note that the minimum level of support required for this parameter is simply that its use must not result in an error." The same minimum applies to `acr_values`.

## Why it exists

A Relying Party states its preference to every provider and reads `acr` in the response to learn what happened. A provider that offers one class reports that class.

## What non-compliance looks like

An OpenID Provider answers `invalid_request` when `acr_values` names a class it does not have. A Relying Party that prefers multi-factor but accepts less cannot sign anyone in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider performs one Authentication Context Class, password sign-in, and lists it in `acr_values_supported`. A request for that class gets it, and a request for any other is completed with the class of the sign-in in `acr`. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page. `TestVoluntaryACRThatCannotBeProvidedReturnsTheSessionsACR` requests an `acr` value the OpenID Provider does not perform as a Voluntary Claim, and with `acr_values`: both complete, and the ID Token's `acr` is the class of the authentication that took place. `TestAcrValuesReturnsAdvertisedContext` reads `acr_values_supported`, requests that value with `acr_values`, and finds it as the `acr` of the ID Token.

The captured passing exchange is `acr-values-requested`. The conformance client reads acr_values_supported from the OpenID Provider's configuration, without recording it, and sends public-app's Authentication Request with that value in acr_values. It signs in as a demo user and redeems the Authorization Code. The request is not refused, and the ID Token's acr is the requested value. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
