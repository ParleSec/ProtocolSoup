---
id: oidc-091
name: display parameter is supported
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
  OPs MUST support the display parameter, as defined in Section 3.1.2.
summary: An OpenID Provider accepts the display parameter. At the least, a request that uses it is not refused.
aliases:
  - display parameter
  - page popup touch wap
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support the display parameter, as defined in Section 3.1.2."

`display` says how the Client would like the pages shown: `page`, `popup`, `touch` or `wap`. Section 15.1 says how little this asks, in a note to the sentence on `display`: "Note that the minimum level of support required for this parameter is simply that its use must not result in an error."

## Why it exists

A Relying Party sends `display=popup` when it opens the sign-in in a small window. A provider with one responsive page has nothing to change, and it must not turn the hint into a failed sign-in.

## What non-compliance looks like

An OpenID Provider answers `invalid_request` for `display=popup`. Relying Parties that open sign-in in a pop-up window cannot use it.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It shows the same sign-in page for every `display` value. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page.

The captured passing exchange is `display-popup`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with display=popup. This OpenID Provider shows the same page for every display value. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
