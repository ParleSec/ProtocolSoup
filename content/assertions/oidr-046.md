---
id: oidr-046
name: Strings are compared code point by code point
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["6"]
assertion_text: >-
  Comparisons between the two strings MUST be performed as a Unicode code
  point to code point equality comparison.
summary: Two strings are equal when they have the same code points in the same order, after JSON escaping is removed. Case folding and other loose matching are not applied.
aliases:
  - String Operations
  - code point comparison
  - JSON escaping
---
## What this requires

Section 6: "Comparisons between the two strings MUST be performed as a Unicode code point to code point equality comparison."

The section gives three steps. The first is "Remove any JSON applied escaping to produce an array of Unicode code points." So a string written in JSON with an escape and the same string written without one are equal. After that the comparison is exact: the same code points, in the same order.

## Why it exists

Every loose comparison is a set of strings an attacker can choose from. Exact comparison has one string that matches, the one that was registered.

## What non-compliance looks like

A server compares case-insensitively, or compares the raw JSON text so that an escaped character does not match the unescaped character.

## How ProtocolSoup tests it

Go's JSON decoder removes the escaping, and the provider compares the results with `==`. `TestRedirectURIComparisonIsCodePointForCodePointWithNoNormalization` posts a registration whose JSON writes the last letter of the Redirection URI as an escape and the slashes as escaped solidus. The decoded response holds the string with the code point itself, and an Authentication Request that sends that code point matches. A sector identifier array that writes the same value with the escape matches it too.

The captured passing exchange is `redirect-uri-registered-with-json-escapes`. The conformance client registers a Client with a request whose JSON writes the last letter of the redirect_uris value as the escape \u00e9 and each slash as \/, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a redirect_uri that has the code point U+00E9 and plain slashes. The Client Registration Response returns the value without the escapes. The OpenID Provider answers with its sign-in page, so the request was accepted. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `redirect-uri-in-another-case`. The conformance client registers a Client with the redirect_uris value https://client.example.org/callback, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with the redirect_uri https://client.example.org/Callback, which differs from it in the case of one letter. The OpenID Provider answers 400 with an error page and sends nothing to that URI. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded.
