---
id: oidc-021
name: Unsupported ui_locales cause no error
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
normative_level: SHOULD NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  ui_locales OPTIONAL. End-User's preferred languages and scripts for the
  user interface, represented as a space-separated list of BCP47 [RFC5646]
  language tag values, ordered by preference. [...] An error SHOULD NOT
  result if some or all of the requested locales are not supported by the
  OpenID Provider.
summary: A ui_locales value the OpenID Provider cannot honour is not an error. The page is shown in a language it has.
aliases:
  - ui_locales
  - preferred languages
  - locale not supported
---
## What this requires

Section 3.1.2.1: "ui_locales OPTIONAL. End-User's preferred languages and scripts for the user interface, represented as a space-separated list of BCP47 [RFC5646] language tag values, ordered by preference." [...] "An error SHOULD NOT result if some or all of the requested locales are not supported by the OpenID Provider."

`ui_locales` is a preference list. The OpenID Provider uses the first language it supports and otherwise its default.

## Why it exists

A Relying Party passes on whatever languages its user prefers and cannot know which ones each OpenID Provider has translated. A sign-in page in the wrong language still signs the End-User in. An error page does not.

## What non-compliance looks like

An OpenID Provider answers `invalid_request` for `ui_locales=mi`. Speakers of any language it has not translated cannot sign in from Relying Parties that send their preference.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It does not act on `ui_locales`: the sign-in page is in English. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page.

The captured passing exchange is `ui-locales-not-supported`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with ui_locales fr-CA cy. The sign-in page is in English. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
