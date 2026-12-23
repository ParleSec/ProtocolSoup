---
id: oidr-007
name: logo_uri is displayed to the End-User during approval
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
  logo_uri OPTIONAL. URL that references a logo for the Client application. If
  present, the server SHOULD display this image to the End-User during
  approval.
summary: When a Client registered a logo_uri, the sign-in page shows that image.
aliases:
  - logo_uri
  - client logo
  - sign-in page
---
## What this requires

Section 2: "logo_uri OPTIONAL. URL that references a logo for the Client application. If present, the server SHOULD display this image to the End-User during approval."

On this OpenID Provider the End-User approves a request by signing in, on a page that names the Client and the scopes it asks for. When the Client registered a `logo_uri`, that page shows the image.

The value has to be an `https` URL on the host of one of the Client's Redirection URIs, or the registration is refused.

## Why it exists

A person deciding whether to sign in recognises a product by its mark faster than by a client name. The same fact is why the image is checked at registration: a logo is the first thing an impostor would borrow.

## What non-compliance looks like

A server stores `logo_uri` and never shows it, so the page the End-User approves on looks the same for every Client. Or it shows the image from any host a Client names.

## How ProtocolSoup tests it

The sign-in page is built from the `client_metadata` template in `userinfo.go`, which puts `logo_uri` in the `src` of an `img` element. `TestSignInPageShowsTheRegisteredLogoAndLinks` registers a Client with `logo_uri`, `client_uri`, `policy_uri` and `tos_uri`, sends its Authentication Request and finds the image in the page. A second Client that registered none of them gets a page with no branding block.

The captured passing exchange is `sign-in-page-shows-the-logo`. The conformance client registers a Client with the logo_uri https://client.example.org/logo.png, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent. The OpenID Provider answers with its sign-in page, which shows that image in an img element. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it.
