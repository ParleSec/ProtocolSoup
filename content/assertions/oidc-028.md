---
id: oidc-028
name: Expired ID Token accepted as id_token_hint
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
  - step-up-authentication
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.2"]
assertion_text: >-
  The OP SHOULD accept ID Tokens when the RP identified by the ID Token
  has a current session or had a recent session at the OP, even when the
  exp time has passed.
summary: An ID Token whose exp has passed is still a valid id_token_hint.
aliases:
  - expired id_token_hint
  - exp of the hint
  - recent session
---
## What this requires

Section 3.1.2.2: "The OP SHOULD accept ID Tokens when the RP identified by the ID Token has a current session or had a recent session at the OP, even when the exp time has passed."

`exp` tells a Relying Party when to stop accepting a token as proof of authentication. As a hint, the token is only a signed statement of which End-User the Relying Party means, and that does not expire with it.

## Why it exists

A Relying Party keeps the last ID Token it received and sends it back days later, when it wants to renew a session. By then the token has usually expired. Refusing it would make the hint useless for the case it was designed for.

## What non-compliance looks like

An OpenID Provider runs `id_token_hint` through its ordinary token validation and rejects expired ones. Silent renewal fails for every user whose last sign-in was more than an hour ago.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. This OpenID Provider keeps no record of Relying Party sessions, so it accepts every ID Token it can still validate as its own, whatever its `exp`: one signed with a current key, or with a retired key the JWK Set still holds. A retired key is held for the lifetime of a refresh token, which is as long as the session that came with an ID Token lasts without the Relying Party receiving a newer one. `TestIDTokenHintMustBeAnIDTokenTheProviderIssued` passes five values as `id_token_hint`. An Access Token, a Refresh Token, an ID Token signed by another key and a string that is no JWT are each refused with `invalid_request` and the request's `state`. An ID Token this OpenID Provider signed, whose `exp` has passed, is accepted and the sign-in page is shown. `TestIDTokenHintIsAcceptedWhileItsSigningKeyIsHeld` passes an expired ID Token signed before a key rotation. It is accepted a minute before the retired key leaves the JWK Set, and refused with `invalid_request` once the key has left.

There is no captured exchange. An ID Token is valid for an hour and the run that obtained it has ended by then, so a capture has no expired ID Token to present.
