---
id: oidc-064
name: Unknown members of an individual Claim request are ignored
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
    sections: ["5.5.1"]
assertion_text: >-
  Other members MAY be defined to provide additional information about the
  requested Claims. Any members used that are not understood MUST be
  ignored.
summary: A member inside an individual Claim request that the OpenID Provider does not understand is ignored.
aliases:
  - Claim request members
  - essential value values
  - unknown member
---
## What this requires

Section 5.5.1: "Other members MAY be defined to provide additional information about the requested Claims. Any members used that are not understood MUST be ignored."

OpenID Connect Core defines `essential`, `value` and `values`. Another member next to them changes nothing about how the three are processed.

## Why it exists

Extensions add detail to a Claim request, a stated purpose for instance. A provider that does not know the extension still knows what `essential` means, and the request stays usable everywhere.

## What non-compliance looks like

An OpenID Provider rejects a Claim request that has a `purpose` member. A Client that follows a profile requiring it is refused.

## How ProtocolSoup tests it

The `claims` parameter is read at the Authorization Endpoint at `/oidc/authorize`, stored with the request, and applied when the ID Token and the UserInfo Response are built. For each requested Claim only `essential`, `value` and `values` are read. `TestClaimsRequestToleratesUnknownMembersAndUnavailableClaims` sends a `claims` parameter with a top-level member and a per-Claim member that no specification defines, and one that requests a Claim the End-User does not have as Essential: each request reaches the sign-in page and completes, and the ID Token is issued without the unavailable Claim.

The captured passing exchange is `claim-request-with-unknown-member`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter that requests auth_time for the ID Token with essential true and a second member, ps_member_not_understood, that no specification defines. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
