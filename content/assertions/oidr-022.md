---
id: oidr-022
name: Human-readable metadata without a language tag is used as-is
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2.1"]
assertion_text: >-
  If such a human-readable field is sent without a language tag, parties using
  it MUST NOT make any assumptions about the language, character set, or
  script of the string value, and the string value MUST be used as-is wherever
  it is presented in a user interface.
summary: "A client_name is stored, returned and shown exactly as the Client sent it: no trimming, no case change, no assumption about its script."
aliases:
  - client_name
  - Metadata Languages and Scripts
  - language tag
---
## What this requires

Section 2.1: "If such a human-readable field is sent without a language tag, parties using it MUST NOT make any assumptions about the language, character set, or script of the string value, and the string value MUST be used as-is wherever it is presented in a user interface."

A `client_name` with no language tag is a string and nothing more. The OpenID Provider keeps it as sent, returns it as sent in the registration and read responses, and shows it as sent on the sign-in page.

On an HTML page "as-is" means the same characters reach the End-User. The page escapes the string for HTML, so markup in a name is displayed as text and not interpreted.

## Why it exists

A server that trims, re-cases or re-encodes a name is assuming things about its language. What is harmless for an English product name damages a name in a script the server's author did not think about.

## What non-compliance looks like

A server trims white space and applies title case before it shows a client name. Or it writes the name into the page without escaping, so a Client named with markup changes the page the End-User signs in on.

## How ProtocolSoup tests it

`applyRegistrationMetadata` in `registration.go` stores `client_name` unchanged, and the sign-in page template in `userinfo.go` escapes it for HTML. `TestClientNameIsUsedAsSentWhereverItIsShown` registers five names: one with markup, an ampersand and quotation marks, one with surrounding spaces, one in Arabic script, one with combining characters and one in kana and han. Each comes back identical in the Client Registration Response and the read response, and each is on the sign-in page escaped for HTML and otherwise unchanged.

The captured passing exchange is `client-name-shown-as-sent`. The conformance client registers a Client whose client_name has a leading and a trailing space and letters of two scripts, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent. The Client Registration Response returns the name as sent, and the sign-in page shows the same characters. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it.
