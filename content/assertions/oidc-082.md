---
id: oidc-082
name: Refresh Token is validated and bound to its Client
protocols:
  - oidc
use_cases:
  - token-refresh
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - back-channel
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["12.1"]
assertion_text: >-
  The Authorization Server MUST validate the Refresh Token, MUST verify
  that it was issued to the Client, and must verify that the Client
  successfully authenticated it has a Client Authentication method.
summary: The Token Endpoint checks that a Refresh Token is valid, was issued to the Client presenting it, and that the Client authenticated if it has a way to.
aliases:
  - Refresh Token validation
  - Refresh Request
  - invalid_grant
---
## What this requires

Section 12.1: "The Authorization Server MUST validate the Refresh Token, MUST verify that it was issued to the Client, and must verify that the Client successfully authenticated it has a Client Authentication method."

Three checks: the token itself, its binding to the Client, and the Client's authentication. A public Client has no authentication method, and the binding is then all there is.

## Why it exists

A Refresh Token is long-lived and stands in for the End-User. Bound to its Client, a stolen one is useless without that Client's credentials. Unbound, it is a master key for the account.

## What non-compliance looks like

A Token Endpoint accepts a Refresh Token from any authenticated Client. An attacker registers their own Client and redeems a token stolen from another application.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. It verifies the Refresh Token, authenticates the Client by its registered method, and answers 400 `invalid_grant` when the token was issued to another Client and 401 `invalid_client` when authentication fails. `TestRefreshTokenIsRedeemedOnlyByTheAuthenticatedClientItWasIssuedTo` presents a Refresh Token four ways: by another Client, by its own Confidential Client without authentication, as a value that is no Refresh Token, and by its own authenticated Client. Only the last is honoured. `TestOpenIDProviderRefreshCannotWidenTheScope` sends a Refresh Request that asks for more scope than was granted and gets 400 `invalid_scope` with no tokens, after which the Refresh Token still works for the scope originally granted.

The captured passing exchange is `refresh-by-the-client-it-was-issued-to`. The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. The Token Endpoint issues new tokens to the Client the Refresh Token was issued to. The sign-in between the first two requests is not recorded. The captured failing exchange is `refresh-token-presented-by-another-client`. The conformance client obtains a Refresh Token for demo-app through the Authorization Code Flow, which is not recorded, and sends a Refresh Request for it as public-app. The Refresh Token was not issued to that Client, and the Token Endpoint answers 400 invalid_grant. The tokens are revoked before the run ends.
