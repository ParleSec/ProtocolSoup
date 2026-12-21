---
id: oidc-075
name: private_key_jwt aud names the Authorization Server
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - back-channel
  - signed-assertion
problem_domains:
  - authentication
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["9"]
assertion_text: >-
  aud REQUIRED. Audience. The aud (audience) Claim. Value that identifies
  the Authorization Server as an intended audience. The Authorization
  Server MUST verify that it is an intended audience for the token.
summary: A private_key_jwt client assertion has to name the Authorization Server in aud, and the server checks that it does.
aliases:
  - private_key_jwt aud
  - client assertion audience
  - JWT client authentication
---
## What this requires

Section 9: "aud REQUIRED. Audience. The aud (audience) Claim. Value that identifies the Authorization Server as an intended audience. The Authorization Server MUST verify that it is an intended audience for the token."

The assertion is a JWT the Client signs to authenticate itself. Its `aud` says which server it was made for.

## Why it exists

A Client may authenticate to several servers with the same key. Without the audience check, an assertion sent to one server could be captured there and replayed to another, authenticating the attacker as the Client.

## What non-compliance looks like

A Token Endpoint verifies the signature of a client assertion and ignores `aud`. A malicious server the Client also uses forwards the assertion and redeems codes in the Client's name.

## How ProtocolSoup tests it

`private_key_jwt` assertions are validated in `internal/protocols/oauth2/clientauth_jwt.go`, which the OpenID Provider's Token Endpoint shares with the OAuth 2.0 one. An assertion whose `aud` does not name this server is refused with `invalid_client`. `TestClientAssertionClaimAndHeaderValidationReasons` presents client assertions that each break one rule, among them an `aud` that does not name this server, and checks each is refused for that reason.

There is no captured exchange. The exchange needs a Client registered with a public key at the Dynamic Client Registration Endpoint. A successful registration returns a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
