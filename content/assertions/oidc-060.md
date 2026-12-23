---
id: oidc-060
name: Members of the claims request that are not understood are ignored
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
  - authorization
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.5"]
assertion_text: >-
  Other members MAY be present. Any members used that are not understood
  MUST be ignored.
summary: A top-level member of the claims parameter that the OpenID Provider does not understand is ignored.
aliases:
  - claims parameter
  - claims request members
  - unknown member
---
## What this requires

Section 5.5: "Other members MAY be present. Any members used that are not understood MUST be ignored."

The `claims` parameter is a JSON object. OpenID Connect Core defines two members, `userinfo` and `id_token`. Anything else is skipped and the two are processed as usual.

## Why it exists

Other specifications add members to the claims request. A Client that uses one of them sends the same request to every OpenID Provider, and a provider that does not know the member still returns the Claims it does understand.

## What non-compliance looks like

An OpenID Provider validates `claims` against a closed schema and answers `invalid_request` for an extra member. A Client built for a profile that extends the parameter cannot sign in.

## How ProtocolSoup tests it

The `claims` parameter is read at the Authorization Endpoint at `/oidc/authorize`, stored with the request, and applied when the ID Token and the UserInfo Response are built. Only the `userinfo` and `id_token` members are read. `TestClaimsRequestToleratesUnknownMembersAndUnavailableClaims` sends a `claims` parameter with a top-level member and a per-Claim member that no specification defines, and one that requests a Claim the End-User does not have as Essential: each request reaches the sign-in page and completes, and the ID Token is issued without the unavailable Claim.

The captured passing exchange is `claims-request-with-unknown-member`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter that has an id_token member and a second top-level member, ps_member_not_understood, that no specification defines. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
