---
id: oidr-031
name: client_secret_expires_at accompanies every issued client_secret
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["3.2"]
assertion_text: >-
  client_secret_expires_at REQUIRED if client_secret is issued. Time at which
  the client_secret will expire or 0 if it will not expire.
summary: "Every response that carries a client_secret also carries client_secret_expires_at: the expiry in seconds since the epoch, or 0 for a secret that does not expire."
aliases:
  - client_secret_expires_at
  - client_secret
  - registration lifetime
---
## What this requires

Section 3.2: "client_secret_expires_at REQUIRED if client_secret is issued. Time at which the client_secret will expire or 0 if it will not expire."

The member is a JSON number of seconds since 1970-01-01T00:00:00Z. It is present whenever `client_secret` is, with 0 standing for a secret that never expires. A response with no `client_secret` has no `client_secret_expires_at`.

A dynamically registered Client at this OpenID Provider lasts for the registration lifetime, and its secret expires with it.

## Why it exists

A Client has to know when its secret stops working so it can register again before then. Without the member it cannot tell a secret that lasts forever from one that lasts an hour.

## What non-compliance looks like

A server issues a secret that it will delete after two hours and returns no `client_secret_expires_at`. The Client finds out when its Token Requests start failing.

## How ProtocolSoup tests it

`buildRegistrationResponse` in `registration.go` writes `client_secret_expires_at` whenever it writes `client_secret`, with 0 when the Client has no expiry. `TestClientSecretExpiresAtAccompaniesEveryIssuedSecret` registers Clients for `client_secret_basic` and `client_secret_post`: each response has a secret and a numeric expiry that equals the registration lifetime from now, and the read response repeats both. Clients for `none` and `private_key_jwt` get neither member. A Client whose secret has no expiry gets 0.

The captured passing exchange is `client-secret-with-its-expiry`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a Client that authenticates with client_secret_basic. The Client Registration Endpoint answers 201 Created, and the response carries a client_secret and a numeric client_secret_expires_at. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
