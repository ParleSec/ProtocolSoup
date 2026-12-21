---
id: oidc-076
name: private_key_jwt assertion is used once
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
  jti REQUIRED. JWT ID. A unique identifier for the token, which can be
  used to prevent reuse of the token. These tokens MUST only be used once,
  unless conditions for reuse were negotiated between the parties; any
  such negotiation is beyond the scope of this specification.
summary: A private_key_jwt client assertion is accepted once. Its jti lets the server spot a second use.
aliases:
  - jti
  - client assertion replay
  - single use assertion
---
## What this requires

Section 9: "jti REQUIRED. JWT ID. A unique identifier for the token, which can be used to prevent reuse of the token. These tokens MUST only be used once, unless conditions for reuse were negotiated between the parties; any such negotiation is beyond the scope of this specification."

`jti` is a unique identifier the Client puts in each assertion. The server remembers the ones it has accepted for as long as they could still be valid.

## Why it exists

An assertion is a credential that travels in a request body. If it could be used again, anyone who saw it once, in a log or a proxy, could authenticate as the Client until it expired.

## What non-compliance looks like

A Token Endpoint checks `exp` on client assertions and keeps no record of `jti`. A captured assertion works for its whole lifetime.

## How ProtocolSoup tests it

`private_key_jwt` assertions are validated in `internal/protocols/oauth2/clientauth_jwt.go`, which the OpenID Provider's Token Endpoint shares with the OAuth 2.0 one. The `jti` of an accepted assertion is recorded until the assertion expires, and a second request that presents it is refused. `TestConcurrentClientAssertionReplayAllowsExactlyOneRequest` presents one client assertion in many requests at once and finds exactly one is accepted. `TestClientAssertionClaimAndHeaderValidationReasons` presents client assertions that each break one rule, among them an `aud` that does not name this server, and checks each is refused for that reason.

There is no captured exchange. The exchange needs a Client registered with a public key at the Dynamic Client Registration Endpoint. A successful registration returns a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
