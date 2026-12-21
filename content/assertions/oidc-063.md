---
id: oidc-063
name: A requested sub value that does not match fails the authentication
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
  When the Claim value does not match the requested value, the Claim is
  not included in the response. If the Claim was sub, a mismatch MUST
  cause the authentication to fail, as described in Section 3.1.2.2.
summary: A requested Claim value that does not match is simply not returned, except for sub, where a mismatch fails the authentication.
aliases:
  - requested Claim value
  - sub mismatch
  - value and values
---
## What this requires

Section 5.5.1: "When the Claim value does not match the requested value, the Claim is not included in the response. If the Claim was sub, a mismatch MUST cause the authentication to fail, as described in Section 3.1.2.2."

`value` and `values` ask for a Claim with particular content. For most Claims a mismatch means the Claim is left out. For `sub` it means the wrong person, and there is no positive response.

## Why it exists

A Client that asks for `sub` with a value is asking for one specific End-User. Leaving the Claim out and returning someone else's tokens would be the worst possible reading of that request.

## What non-compliance looks like

An OpenID Provider handles `sub` like any other requested value and drops it on mismatch, then issues tokens for the signed-in user. The Client receives an ID Token for a person it did not ask about.

## How ProtocolSoup tests it

The `claims` parameter is read at the Authorization Endpoint at `/oidc/authorize`, stored with the request, and applied when the ID Token and the UserInfo Response are built. A requested `sub` value is checked at the Authorization Endpoint against the End-User of the session and of the sign-in, and a mismatch is answered with `login_required`. `TestRequestedSubValueMustBeTheEndUser` requests a `sub` value for the ID Token with `claims`. The End-User that value identifies gets a code, from a session or by signing in. Another End-User gets `login_required`, from a session or by signing in. `TestRequestedClaimValueThatDoesNotMatchIsNotReturned` requests `email` with a `value` and with `values`. When the End-User's email matches, the ID Token and the UserInfo Response carry it. When it does not, the request still completes and neither carries `email`.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
