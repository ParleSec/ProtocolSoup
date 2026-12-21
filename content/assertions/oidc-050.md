---
id: oidc-050
name: Unsupported claims_locales cause no error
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
  - authorization
related_concepts:
  - id-token
normative_level: SHOULD NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.2"]
assertion_text: >-
  claims_locales OPTIONAL. End-User's preferred languages and scripts for
  Claims being returned, represented as a space-separated list of BCP47
  [RFC5646] language tag values, ordered by preference. An error SHOULD
  NOT result if some or all of the requested locales are not supported by
  the OpenID Provider.
summary: A claims_locales value the OpenID Provider cannot honour is not an error. The Claims come back in the language it has.
aliases:
  - claims_locales
  - Claims languages
  - locale not supported
---
## What this requires

Section 5.2: "claims_locales OPTIONAL. End-User's preferred languages and scripts for Claims being returned, represented as a space-separated list of BCP47 [RFC5646] language tag values, ordered by preference. An error SHOULD NOT result if some or all of the requested locales are not supported by the OpenID Provider."

`claims_locales` is a preference list for Claims that have language variants, a name or an address for instance.

## Why it exists

A Relying Party passes on its user's preference without knowing which languages each OpenID Provider holds Claims in. Claims in another language are still usable. A refused sign-in is not.

## What non-compliance looks like

An OpenID Provider answers `invalid_request` for `claims_locales=ja`. A Relying Party that forwards its users' language settings cannot sign Japanese-speaking users in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It does not act on `claims_locales`: the demo users' Claims have one language each. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page.

The captured passing exchange is `claims-locales-not-supported`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with claims_locales fr-CA cy. The OpenID Provider holds its Claims in one language. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
