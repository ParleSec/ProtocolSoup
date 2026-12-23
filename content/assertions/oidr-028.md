---
id: oidr-028
name: client_id is unique to one registered Client
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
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
  client_id REQUIRED. Unique Client Identifier. It MUST NOT be currently valid
  for any other registered Client.
summary: Every registration is issued its own client_id, different from every other Client's, the seeded ones included.
aliases:
  - client_id
  - Client Identifier
  - Client Registration Response
---
## What this requires

Section 3.2: "client_id REQUIRED. Unique Client Identifier. It MUST NOT be currently valid for any other registered Client."

Every Client Registration Response carries a `client_id`, and no two Clients registered at the same time have the same one. Two identical requests make two Clients.

This OpenID Provider generates each `client_id` from 18 random bytes.

## Why it exists

The `client_id` is what every other record hangs from: the Redirection URIs, the keys, the grants. Two Clients behind one identifier would share them all.

## What non-compliance looks like

A server derives the `client_id` from the client name or the first Redirection URI. A second registration with the same values is handed the first Client's identifier.

## How ProtocolSoup tests it

`issueDynamicClient` in `registration.go` draws the `client_id` from `crypto/rand`. `TestEveryRegistrationIssuesItsOwnClientIDAndSecret` sends the same registration request forty times. Each response has a `client_id`, none repeats, and none is the identifier of a Client the Mock IdP was seeded with.

The captured passing exchange is `two-registrations-two-client-ids`. The conformance client sends the same Client Registration Request twice. Each is answered 201 Created, and the two responses carry different client_id values. Both Clients are deleted afterwards at their Client Configuration Endpoints, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
