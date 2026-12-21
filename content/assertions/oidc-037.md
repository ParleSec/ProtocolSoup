---
id: oidc-037
name: Authorization Code is redeemed only by the Client it was issued to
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
  [...] Ensure the Authorization Code was issued to the authenticated
  Client.
summary: The Token Endpoint redeems an Authorization Code only for the Client it was issued to.
aliases:
  - code bound to Client
  - invalid_grant
  - Authorization Code validation
---
## What this requires

Section 3.1.3.2: "The Authorization Server MUST validate the Token Request as follows:" [...] "Ensure the Authorization Code was issued to the authenticated Client."

Authenticating is not enough. The Client that authenticates has to be the one named in the request that produced the code.

## Why it exists

A code is issued for one Client's request, with that Client's `redirect_uri` and `nonce`. If another Client could redeem it, a malicious application with its own valid credentials could turn a stolen code into the victim's tokens.

## What non-compliance looks like

A Token Endpoint checks the Client's secret and the code separately and never compares the two. Any registered Client can redeem any code.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. The stored code records the `client_id` it was issued to, and a Token Request from any other Client is answered 400 `invalid_grant`. `TestAuthorizationCodeBoundToIssuingClient` issues a code to one Client and has a second Client redeem it with its own valid credentials: the Token Endpoint answers 400 `invalid_grant`.

The captured passing exchange is `code-redeemed-by-its-client`. The conformance client sends demo-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint, authenticating as demo-app with HTTP Basic. The code was issued to demo-app and demo-app redeems it. The sign-in between the two requests is not recorded. The captured failing exchange is `code-issued-to-another-client`. The conformance client obtains an Authorization Code for public-app without recording it, and sends the Token Request as demo-app, which authenticates with HTTP Basic. The code was not issued to the authenticated Client, and the Token Endpoint answers 400 invalid_grant.
