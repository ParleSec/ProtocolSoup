---
id: oidc-049
name: Hybrid Flow ID Tokens carry the same authentication Claims
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
problem_domains:
  - authentication
related_concepts:
  - id-token
  - jwt
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.3.3.6"]
assertion_text: >-
  All Claims about the Authentication event present in either SHOULD be
  present in both.
summary: When the Hybrid Flow returns two ID Tokens, the Claims about the authentication that one carries are in the other too.
aliases:
  - Hybrid Flow authentication Claims
  - auth_time acr amr
  - two ID Tokens
---
## What this requires

Section 3.3.3.6: "All Claims about the Authentication event present in either SHOULD be present in both."

The Claims about the Authentication event are `auth_time`, `acr` and `amr`. The second token may add Claims about the End-User, but it describes the same authentication.

## Why it exists

A Client may validate either token, or both. If `auth_time` were only in one, a Client that enforces `max_age` on its server would fail a sign-in that its front end had accepted.

## What non-compliance looks like

An OpenID Provider puts `acr` in the ID Token from the Authorization Endpoint only. A back end that requires a particular `acr` rejects the token it gets from the Token Endpoint.

## How ProtocolSoup tests it

Both ID Tokens are built from the authentication stored with the request, so `auth_time`, `acr` and `amr` are the same in the token from `/oidc/authorize` and the one from `/oidc/token`. `TestHybridFlowIDTokensAgree` runs `code id_token`, redeems the code, and compares the ID Token from the Authorization Endpoint with the one from the Token Endpoint: `iss`, `sub`, `auth_time`, `acr` and `amr` are the same in both.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
