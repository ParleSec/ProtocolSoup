---
id: oidr-009
name: policy_uri is displayed to the End-User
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
  policy_uri OPTIONAL. URL that the Relying Party Client provides to the
  End-User to read about how the profile data will be used. [...] The OpenID
  Provider SHOULD display this URL to the End-User if it is given.
summary: When a Client registered a policy_uri, the sign-in page links to it.
aliases:
  - policy_uri
  - privacy policy
  - sign-in page
---
## What this requires

Section 2: "policy_uri OPTIONAL. URL that the Relying Party Client provides to the End-User to read about how the profile data will be used. [...] The OpenID Provider SHOULD display this URL to the End-User if it is given."

When the Client registered a `policy_uri`, the sign-in page of this OpenID Provider links to it as Privacy Policy.

The value has to be an `https` URL on the host of one of the Client's Redirection URIs, or the registration is refused.

## Why it exists

Signing in releases Claims about the End-User to the Client. The policy is the Client's statement of what it does with them, and the moment to read it is before they are released.

## What non-compliance looks like

A server accepts `policy_uri` and shows nothing, so the End-User approves the release of profile data with no way to see how it will be used.

## How ProtocolSoup tests it

The `client_metadata` template in `userinfo.go` renders `policy_uri` as the `href` of a link. `TestSignInPageShowsTheRegisteredLogoAndLinks` registers a `policy_uri` that has a query with an ampersand, sends the Client's Authentication Request and finds an anchor with that URL, escaped for HTML, as its `href`.

The captured passing exchange is `sign-in-page-links-to-the-policy`. The conformance client registers a Client with the policy_uri https://client.example.org/privacy, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent. The OpenID Provider answers with its sign-in page, which links to that URL as Privacy Policy. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it.
