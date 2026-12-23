---
id: oidc-092
name: ui_locales and claims_locales are supported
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
    sections: ["15.1"]
assertion_text: >-
  OPs MUST support requests for preferred languages and scripts for the
  user interface and for Claims via the ui_locales and claims_locales
  request parameters, as defined in Section 3.1.2.
summary: An OpenID Provider accepts ui_locales and claims_locales. At the least, a request that uses them is not refused.
aliases:
  - ui_locales
  - claims_locales
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support requests for preferred languages and scripts for the user interface and for Claims via the ui_locales and claims_locales request parameters, as defined in Section 3.1.2."

Both are lists of language tags in order of preference, one for the pages and one for the Claims. Section 15.1 says how little this asks, in a note to the sentence on `display`: "Note that the minimum level of support required for this parameter is simply that its use must not result in an error." The same minimum applies to these two parameters.

## Why it exists

Relying Parties forward their users' language preferences as a matter of course. A provider with one language still has to take the request.

## What non-compliance looks like

An OpenID Provider treats unknown language tags as a malformed request. Relying Parties serving a multilingual audience see sign-ins fail for some users and not others.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It accepts both parameters and shows its English sign-in page. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page.

The captured passing exchange is `ui-locales-and-claims-locales`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with ui_locales fr-CA cy and claims_locales fr-CA cy. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
