---
id: oidr-034
name: A Registration Access Token opens only the Client it was issued to
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - bearer
  - back-channel
problem_domains:
  - federation
  - authorization
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.1"]
assertion_text: >-
  These common patterns can help the Server to more easily determine the
  Client to which the request pertains, which MUST be matched against the
  Client to which the Registration Access Token was issued.
summary: A Registration Access Token works at the Client Configuration Endpoint of the Client it was issued to, and at no other Client's.
aliases:
  - registration_access_token
  - Client Configuration Endpoint
  - invalid_token
---
## What this requires

Section 4.1: "These common patterns can help the Server to more easily determine the Client to which the request pertains, which MUST be matched against the Client to which the Registration Access Token was issued."

The URL says which Client a request is about, and the token says which Client is asking. The two have to be the same Client. A valid token for one Client is not a valid token at another Client's URL.

This OpenID Provider keeps a SHA-256 hash of each Client's current token and compares it, in constant time, with the hash of the token presented at that Client's URL.

## Why it exists

Client identifiers are not secret. If any valid Registration Access Token opened any Client's record, registering one Client would be enough to read every other Client's secret.

## What non-compliance looks like

A server checks that the token is one it issued and then loads the Client named in the URL. A Client reads, or deletes, another Client's registration by changing the last path segment.

## How ProtocolSoup tests it

`authenticateRegistrationManagement` in `registration.go` loads the Client named in the URL and compares the presented token with that Client's own. `TestRegistrationAccessTokenOpensOnlyItsOwnClient` registers two Clients and sends GET, PUT and DELETE to the second one's endpoint with the first one's token. Each is answered 401 with `invalid_token`, no response names the second Client's metadata, and its stored registration is unchanged. Each token still reads its own Client.

The captured passing exchange is `registration-access-token-at-its-own-client`. The conformance client registers two Clients, which is not recorded, and sends a Client Read Request to the first Client's Client Configuration Endpoint with the first Client's Registration Access Token. The read is answered 200 with that Client's registration. Both Clients are deleted afterwards at their Client Configuration Endpoints, which is not recorded. The captured failing exchange is `registration-access-token-at-another-client`. The conformance client registers two Clients, which is not recorded, and sends a Client Read Request to the second Client's Client Configuration Endpoint with the first Client's Registration Access Token. The endpoint answers 401 with a Bearer challenge that carries invalid_token. Both Clients are deleted afterwards at their Client Configuration Endpoints, which is not recorded.
