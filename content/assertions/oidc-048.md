---
id: oidc-048
name: Hybrid Flow ID Tokens carry the same iss and sub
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.3.3.6"]
assertion_text: >-
  If an ID Token is returned from both the Authorization Endpoint and from
  the Token Endpoint, which is the case for the response_type values code
  id_token and code id_token token, the iss and sub Claim Values MUST be
  identical in both ID Tokens.
summary: When the Hybrid Flow returns two ID Tokens, one from each endpoint, both name the same Issuer and the same End-User.
aliases:
  - Hybrid Flow ID Tokens
  - iss and sub identical
  - two ID Tokens
---
## What this requires

Section 3.3.3.6: "If an ID Token is returned from both the Authorization Endpoint and from the Token Endpoint, which is the case for the response_type values code id_token and code id_token token, the iss and sub Claim Values MUST be identical in both ID Tokens."

`code id_token` and `code id_token token` return one ID Token in the fragment and a second when the code is redeemed. `iss` and `sub` are the same in both.

## Why it exists

The Client uses the first token in the browser and the second on its server. If they could name different people, the two halves of one application would disagree about who signed in, and a swapped code would go unnoticed.

## What non-compliance looks like

An OpenID Provider derives pairwise `sub` values differently at its two endpoints. The Client's front end and back end each create a different account for the same person.

## How ProtocolSoup tests it

Both ID Tokens are built from the same stored request: the Authorization Endpoint at `/oidc/authorize` issues the first, and the code it returns carries the End-User and Client that the Token Endpoint at `/oidc/token` uses for the second. `TestHybridFlowIDTokensAgree` runs `code id_token`, redeems the code, and compares the ID Token from the Authorization Endpoint with the one from the Token Endpoint: `iss`, `sub`, `auth_time`, `acr` and `amr` are the same in both.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
