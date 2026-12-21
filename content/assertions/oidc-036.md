---
id: oidc-036
name: Confidential Client authenticates at the Token Endpoint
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
    sections: ["3.1.3.1"]
assertion_text: >-
  If the Client is a Confidential Client, then it MUST authenticate to the
  Token Endpoint using the authentication method registered for its
  client_id, as described in Section 9.
summary: A Confidential Client authenticates at the Token Endpoint with the method registered for it. A Token Request that does not is refused.
aliases:
  - client authentication
  - Token Endpoint authentication
  - invalid_client
---
## What this requires

Section 3.1.3.1: "If the Client is a Confidential Client, then it MUST authenticate to the Token Endpoint using the authentication method registered for its client_id, as described in Section 9."

The sentence is addressed to the Client. What ProtocolSoup shows is the other side: the Token Endpoint refuses a Confidential Client's Token Request that carries no credentials or wrong ones.

## Why it exists

Client authentication is what binds an Authorization Code to the application it was issued to. Without it, a code taken from a redirect can be redeemed by whoever holds it.

## What non-compliance looks like

A Token Endpoint accepts `client_id` alone from a Client that has a secret. A code intercepted in a browser history is redeemed by the interceptor.

## How ProtocolSoup tests it

The Token Endpoint is `/oidc/token`. A Token Request from a Client that has a secret must authenticate. A failure is answered 401 `invalid_client`, with a `WWW-Authenticate: Basic` challenge when the Client used HTTP Basic. `TestTokenEndpointInvalidClientReturnsBasicChallenge` sends a Token Request with wrong HTTP Basic credentials and gets 401 `invalid_client` with a `WWW-Authenticate: Basic` challenge. `TestAuthorizationCodeBoundToIssuingClient` issues a code to one Client and has a second Client redeem it with its own valid credentials: the Token Endpoint answers 400 `invalid_grant`.

The captured passing exchange is `confidential-client-authenticates`. The conformance client sends demo-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint, authenticating as demo-app with HTTP Basic. The Token Endpoint issues the tokens. The sign-in between the two requests is not recorded. The captured failing exchange is `confidential-client-without-authentication`. The conformance client obtains an Authorization Code for demo-app, a Confidential Client, without recording it, and sends the Token Request with demo-app's client_id in the body and no Client Authentication. The Token Endpoint answers 401 invalid_client.
