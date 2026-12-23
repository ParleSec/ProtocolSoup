---
id: oidr-008
name: client_uri is displayed as a link the End-User can follow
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
  client_uri OPTIONAL. URL of the home page of the Client. [...] If present,
  the server SHOULD display this URL to the End-User in a followable fashion.
summary: When a Client registered a client_uri, the sign-in page links to it.
aliases:
  - client_uri
  - client home page
  - sign-in page
---
## What this requires

Section 2: "client_uri OPTIONAL. URL of the home page of the Client. [...] If present, the server SHOULD display this URL to the End-User in a followable fashion."

"In a followable fashion" means a link the End-User can open, not text to copy. When the Client registered a `client_uri`, the sign-in page of this OpenID Provider carries a link to it that opens in a new tab.

The value has to be an `https` URL, or the registration is refused.

## Why it exists

The home page is how an End-User checks who is asking. Shown as a link, it can be opened and read before the End-User enters a password.

## What non-compliance looks like

A server prints the URL as plain text or leaves it out. The End-User has the Client's name and nothing to check it against.

## How ProtocolSoup tests it

The `client_metadata` template in `userinfo.go` renders `client_uri` as the `href` of a link labelled Client Home. `TestSignInPageShowsTheRegisteredLogoAndLinks` registers a Client with the four display URLs, sends its Authentication Request and finds an anchor whose `href` is the registered `client_uri`.

The captured passing exchange is `sign-in-page-links-to-the-client-home-page`. The conformance client registers a Client with the client_uri https://client.example.org/, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent. The OpenID Provider answers with its sign-in page, which links to that URL as Client Home. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it.
