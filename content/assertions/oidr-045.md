---
id: oidr-045
name: Unicode Normalization is not applied before a comparison
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["6"]
assertion_text: >-
  Unicode Normalization [USA15] MUST NOT be applied at any point to either the
  JSON string or to the string it is to be compared against.
summary: Strings are compared as they are. Two strings that look the same and differ in their code points, such as a composed and a decomposed accent, are different values.
aliases:
  - Unicode Normalization
  - String Operations
  - NFC and NFD
---
## What this requires

Section 6: "Unicode Normalization [USA15] MUST NOT be applied at any point to either the JSON string or to the string it is to be compared against."

The letter é can be one code point, U+00E9, or two, U+0065 followed by U+0301. Normalisation would make them equal. The specification forbids it: a registered value in one form and a request value in the other do not match.

## Why it exists

Normalisation is not one operation. There are four forms, and libraries differ in which they apply and when. If each side normalised in its own way, a value could match at one party and not at another, and a comparison that guards a redirect would depend on a library version.

## What non-compliance looks like

A server normalises `redirect_uris` to NFC when it stores them and normalises the `redirect_uri` parameter before comparing. A request with a decomposed path is accepted for a Client that registered the composed one.

## How ProtocolSoup tests it

This OpenID Provider compares registered values with Go's `==` on the decoded strings and calls no normalisation function. `TestRedirectURIComparisonIsCodePointForCodePointWithNoNormalization` registers a Redirection URI whose path ends in U+00E9. An Authentication Request with the same code points gets the sign-in page, and one with U+0065 U+0301 is answered 400 with no redirect. The same two forms are compared against a sector identifier array and do not match, and both register side by side as two Redirection URIs.

The captured passing exchange is `redirect-uri-with-the-registered-code-points`. The conformance client registers a Client whose redirect_uris value ends in the letter é as the single code point U+00E9, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a redirect_uri of the same code points. The OpenID Provider answers with its sign-in page, so the request was accepted. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `redirect-uri-in-decomposed-form`. The conformance client registers a Client whose redirect_uris value ends in the letter é as the single code point U+00E9, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a redirect_uri that ends in U+0065 followed by the combining accent U+0301, which Unicode Normalization would make equal to the registered value. The OpenID Provider answers 400 with an error page and sends nothing to that URI. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded.
