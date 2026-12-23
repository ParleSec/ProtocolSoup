---
id: oidc-027
name: id_token_hint is an ID Token this OpenID Provider issued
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.2"]
assertion_text: >-
  When an id_token_hint is present, the OP MUST validate that it was the
  issuer of the ID Token.
summary: An id_token_hint is accepted only if it is an ID Token this OpenID Provider issued. Anything else is refused.
aliases:
  - id_token_hint validation
  - issuer of the hint
  - invalid_request
---
## What this requires

Section 3.1.2.2: "When an id_token_hint is present, the OP MUST validate that it was the issuer of the ID Token."

The OpenID Provider verifies the signature with its own keys and checks `iss`. An Access Token, a token from another issuer, an altered token or an unsigned one is not a hint.

## Why it exists

The hint names an End-User. If the OpenID Provider took the `sub` from a token it had not verified, anyone could write a token naming any End-User and probe, through `prompt=none`, whether that person has a session.

## What non-compliance looks like

An OpenID Provider decodes `id_token_hint` without verifying it. An attacker edits the `sub` of an old token and learns which accounts are signed in on a shared browser.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The hint is verified with the key its `kid` names in the OpenID Provider's key set, among the current keys and the retired keys the JWK Set still holds, and its `iss` and token type are checked. A hint that fails is answered with `invalid_request`. `TestIDTokenHintMustBeAnIDTokenTheProviderIssued` passes five values as `id_token_hint`. An Access Token, a Refresh Token, an ID Token signed by another key and a string that is no JWT are each refused with `invalid_request` and the request's `state`. An ID Token this OpenID Provider signed, whose `exp` has passed, is accepted and the sign-in page is shown. `TestIDTokenHintIsAcceptedWhileItsSigningKeyIsHeld` passes an ID Token signed with a key that was rotated out so long ago that it has left the JWK Set. The OpenID Provider can no longer validate that it issued the token, and refuses it with `invalid_request`.

The captured passing exchange is `id-token-hint-issued-by-the-provider`. The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, and passes it as id_token_hint in a new Authentication Request. The OpenID Provider answers with its sign-in page, so the request was accepted. The captured failing exchange is `id-token-hint-with-another-signature`. The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, replaces the first character of its JWS Signature, and passes the result as id_token_hint in a new Authentication Request. The value is no longer a token this OpenID Provider signed. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request.
