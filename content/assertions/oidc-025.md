---
id: oidc-025
name: Requested sub value gets a positive response only for that End-User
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
    sections: ["3.1.2.2"]
assertion_text: >-
  If the sub (subject) Claim is requested with a specific value for the ID
  Token, the Authorization Server MUST only send a positive response if
  the End-User identified by that sub value has an active session with the
  Authorization Server or has been Authenticated as a result of the
  request.
summary: When a request asks for a specific sub value, the OpenID Provider answers positively only if that End-User is the one in the session or the one who signs in.
aliases:
  - requested sub value
  - claims parameter sub
  - specific End-User
---
## What this requires

Section 3.1.2.2: "If the sub (subject) Claim is requested with a specific value for the ID Token, the Authorization Server MUST only send a positive response if the End-User identified by that sub value has an active session with the Authorization Server or has been Authenticated as a result of the request."

The value is requested with the `claims` parameter, as `sub` with a `value` under `id_token`. It is a demand, where most requested Claim values are preferences.

## Why it exists

A Relying Party that already knows who should be signing in, during a step-up for example, asks for that person by `sub`. A positive response for anyone else would attach a stranger's authentication to the transaction.

## What non-compliance looks like

An OpenID Provider treats the requested `sub` like any other Claim value and returns whoever is signed in. A Relying Party that trusts the request confirms a payment with the wrong person's authentication.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The requested value is compared with the `sub` the Client would receive for the End-User of the session, and again for the End-User who signs in. A mismatch is answered with `login_required`. `TestRequestedSubValueMustBeTheEndUser` requests a `sub` value for the ID Token with `claims`. The End-User that value identifies gets a code, from a session or by signing in. Another End-User gets `login_required`, from a session or by signing in. `TestIDTokenHintForAnotherEndUserGetsNoTokens` passes one End-User's ID Token as `id_token_hint`. From that End-User's session the request gets a code. From another End-User's session with `prompt=none` it gets `login_required` and no code. When another End-User signs in on the page, the response is `login_required` with the `state`, no code, and no session is created.

The captured passing exchange is `requested-sub-of-the-end-user`. The conformance client first learns the demo user's sub from an ID Token for public-app, obtained through an Authorization Code Flow that is not recorded. It then sends public-app's Authentication Request with a claims parameter that requests that sub value for the ID Token, signs in as the same demo user, and redeems the Authorization Code. The ID Token carries the requested sub. The sign-in between the two requests is not recorded. There is no failing exchange. The refusal this requirement calls for answers the sign-in of a different End-User. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
