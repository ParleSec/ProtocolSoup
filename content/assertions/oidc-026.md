---
id: oidc-026
name: No tokens for a different End-User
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
    sections: ["3.1.2.2"]
assertion_text: >-
  The Authorization Server MUST NOT reply with an ID Token or Access Token
  for a different user, even if they have an active session with the
  Authorization Server.
summary: The OpenID Provider never answers a request for one End-User with tokens for another, even when the other has a session.
aliases:
  - different user
  - wrong End-User
  - sub mismatch
---
## What this requires

Section 3.1.2.2: "The Authorization Server MUST NOT reply with an ID Token or Access Token for a different user, even if they have an active session with the Authorization Server."

This is the other half of the rule for a requested `sub` and for `id_token_hint`. Having some session is not a reason to answer. The answer for the wrong End-User is an error with no `code`, no ID Token and no Access Token.

## Why it exists

The tokens are the authentication. If they describe a different person than the one asked for, a Relying Party that compares only at the start of a transaction signs the wrong account in or releases the wrong data.

## What non-compliance looks like

An OpenID Provider with a session for one End-User receives a request for another and returns the first one's ID Token. The Relying Party's check of `sub`, if it has one, is the only thing between the two accounts.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. When the End-User of the session or of the sign-in is not the one the request names, the response carries `login_required` and nothing else, and a sign-in by the other End-User leaves no session behind. `TestIDTokenHintForAnotherEndUserGetsNoTokens` passes one End-User's ID Token as `id_token_hint`. From that End-User's session the request gets a code. From another End-User's session with `prompt=none` it gets `login_required` and no code. When another End-User signs in on the page, the response is `login_required` with the `state`, no code, and no session is created. `TestRequestedSubValueMustBeTheEndUser` requests a `sub` value for the ID Token with `claims`. The End-User that value identifies gets a code, from a session or by signing in. Another End-User gets `login_required`, from a session or by signing in.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
