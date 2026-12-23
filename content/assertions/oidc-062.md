---
id: oidc-062
name: No error when a requested Claim is not returned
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.5.1"]
assertion_text: >-
  Note that even if the Claims are not available because the End-User did
  not authorize their release or they are not present, the Authorization
  Server MUST NOT generate an error when Claims are not returned, whether
  they are Essential or Voluntary, unless otherwise specified in the
  description of the specific claim.
summary: A requested Claim that cannot be returned is left out. The request does not fail, whether the Claim was Essential or Voluntary.
aliases:
  - Essential Claim
  - Voluntary Claim
  - Claim not returned
---
## What this requires

Section 5.5.1: "Note that even if the Claims are not available because the End-User did not authorize their release or they are not present, the Authorization Server MUST NOT generate an error when Claims are not returned, whether they are Essential or Voluntary, unless otherwise specified in the description of the specific claim."

Essential is the Client's statement of what it needs for a smooth experience. It is not a condition on the sign-in. The exceptions are the Claims whose own description says otherwise, `sub` and `acr`.

## Why it exists

The End-User may decline to release a Claim, or may not have one. If that failed the sign-in, the End-User would be locked out for keeping something private. The Client gets the tokens, sees what is missing and decides what to do.

## What non-compliance looks like

An OpenID Provider answers `access_denied` when an Essential Claim is unavailable. Users without a phone number on file cannot sign in to a Relying Party that marked `phone_number` essential.

## How ProtocolSoup tests it

The `claims` parameter is read at the Authorization Endpoint at `/oidc/authorize`, stored with the request, and applied when the ID Token and the UserInfo Response are built. A requested Claim is added only when the End-User has a value for it and, where a value was requested, the value matches. `TestClaimsRequestToleratesUnknownMembersAndUnavailableClaims` sends a `claims` parameter with a top-level member and a per-Claim member that no specification defines, and one that requests a Claim the End-User does not have as Essential: each request reaches the sign-in page and completes, and the ID Token is issued without the unavailable Claim. `TestRequestedClaimValueThatDoesNotMatchIsNotReturned` requests `email` with a `value` and with `values`. When the End-User's email matches, the ID Token and the UserInfo Response carry it. When it does not, the request still completes and neither carries `email`.

The captured passing exchange is `essential-claim-not-available`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The Authentication Request carries a claims parameter that requests http://example.info/claims/groups for the ID Token as an Essential Claim. The OpenID Provider holds no such Claim for any End-User. The request is not refused, and the ID Token is issued without the Claim. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
