---
id: oidc-038
name: Authorization Code is not accepted a second time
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
problem_domains:
  - authentication
  - authorization
related_concepts:
  - id-token
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.3.2"]
assertion_text: >-
  The Authorization Server MUST validate the Token Request as follows:
  [...] If possible, verify that the Authorization Code has not been
  previously used.
summary: An Authorization Code works once. A second Token Request with the same code is refused.
aliases:
  - code replay
  - Authorization Code reuse
  - single use code
---
## What this requires

Section 3.1.3.2: "The Authorization Server MUST validate the Token Request as follows:" [...] "If possible, verify that the Authorization Code has not been previously used."

The words if possible allow for servers that cannot track use. One that can, does. RFC 6749 adds that the tokens already issued from the code should then be revoked.

## Why it exists

A code passes through the browser and may be seen there. Section 16.9 names the threat: "An Attacker attempts to use a one-time use token such as an Authorization Code that has already been used once with the intended Resource." A second use is a sign that the code leaked.

## What non-compliance looks like

A Token Endpoint accepts a code for its whole ten-minute lifetime. An attacker who reads the callback URL from a log redeems the code after the Relying Party has.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A code is marked used when it is redeemed. A second Token Request with it is answered 400 `invalid_grant`, and the Access Token issued the first time stops working. `TestAuthorizationCodeReplayRevokesAccessToken` redeems a code, uses the Access Token at the UserInfo Endpoint, then presents the code again: the second Token Request gets 400 `invalid_grant`, and the Access Token from the first is then refused with 401.

The captured passing exchange is `code-redeemed-once`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The code is presented once and the Token Endpoint issues the tokens. The sign-in between the two requests is not recorded. The captured failing exchange is `code-redeemed-twice`. The conformance client obtains an Authorization Code for public-app and redeems it, without recording either step. It then sends the same Token Request again. The Token Endpoint answers 400 invalid_grant. The tokens of the first redemption are revoked before the run ends.
