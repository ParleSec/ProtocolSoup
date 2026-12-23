---
id: oidr-029
name: A client_secret is assigned to one Client only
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["3.2"]
assertion_text: >-
  The same Client Secret value MUST NOT be assigned to multiple Clients.
summary: Every confidential Client is issued its own client_secret, generated for it alone.
aliases:
  - client_secret
  - Client Secret
  - Client Registration Response
---
## What this requires

Section 3.2: "The same Client Secret value MUST NOT be assigned to multiple Clients."

A Client that authenticates with `client_secret_basic` or `client_secret_post` is issued a `client_secret`. The value is generated for that Client and given to no other.

This OpenID Provider generates each secret from 32 random bytes.

## Why it exists

A secret proves which Client is calling. If two Clients held the same one, either could authenticate as the other.

## What non-compliance looks like

A server issues a secret derived from a value shared between registrations, or hands out one configured default. Learning one Client's secret then gives away another's.

## How ProtocolSoup tests it

`applyRegistrationMetadata` in `registration.go` draws the `client_secret` from `crypto/rand`. `TestEveryRegistrationIssuesItsOwnClientIDAndSecret` sends the same registration request forty times and checks that no `client_secret` repeats and none is a seeded Client's. It also checks that no Registration Access Token repeats.

The captured passing exchange is `two-registrations-two-client-secrets`. The conformance client sends the same Client Registration Request twice, for a Client that authenticates with client_secret_basic. Each is answered 201 Created, and the two responses carry different client_secret values. Both Clients are deleted afterwards at their Client Configuration Endpoints, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
