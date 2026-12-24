---
id: oidr-010
name: tos_uri is displayed to the End-User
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  tos_uri OPTIONAL. URL that the Relying Party Client provides to the End-User
  to read about the Relying Party's terms of service. [...] The OpenID
  Provider SHOULD display this URL to the End-User if it is given.
summary: When a Client registered a tos_uri, the sign-in page links to it.
aliases:
  - tos_uri
  - terms of service
  - sign-in page
---
## What this requires

Section 2: "tos_uri OPTIONAL. URL that the Relying Party Client provides to the End-User to read about the Relying Party's terms of service. [...] The OpenID Provider SHOULD display this URL to the End-User if it is given."

When the Client registered a `tos_uri`, the sign-in page of this OpenID Provider links to it as Terms of Service.

The value has to be an `https` URL, or the registration is refused.

## Why it exists

By signing in the End-User starts using the Relying Party's service. Its terms belong next to that decision.

## What non-compliance looks like

A server stores `tos_uri` and never shows it. The Client registered the link for the End-User, and the End-User never sees it.

## How ProtocolSoup tests it

The `client_metadata` template in `userinfo.go` renders `tos_uri` as the `href` of a link. `TestSignInPageShowsTheRegisteredLogoAndLinks` registers a Client with the four display URLs, sends its Authentication Request and finds an anchor whose `href` is the registered `tos_uri`.

The captured passing exchange is `sign-in-page-links-to-the-terms-of-service`. The conformance client registers a Client with the tos_uri https://client.example.org/terms, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent. The OpenID Provider answers with its sign-in page, which links to that URL as Terms of Service. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it.
