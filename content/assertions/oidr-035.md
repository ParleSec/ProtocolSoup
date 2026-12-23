---
id: oidr-035
name: A Client Read Request is idempotent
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.2"]
assertion_text: >-
  This operation SHOULD be idempotent -- not causing changes to the Client
  configuration.
summary: A GET to the Client Configuration Endpoint returns the registration and changes nothing. The same read gives the same document every time.
aliases:
  - Client Read Request
  - Client Configuration Endpoint
  - idempotent GET
---
## What this requires

Section 4.2: "This operation SHOULD be idempotent -- not causing changes to the Client configuration."

"This operation" is the HTTP GET to the Client Configuration Endpoint with the Registration Access Token. Sending it once or ten times leaves the Client's registration the same.

## Why it exists

GET is the method clients, proxies and libraries feel free to repeat. A read with side effects would change a registration every time a request was retried.

## What non-compliance looks like

A server rotates the Registration Access Token or the client secret on every read. A Client whose first response is lost on the network has a token that no longer works and no way to learn the new one.

## How ProtocolSoup tests it

The GET branch of `handleRegisterClient` in `registration.go` writes the stored Client and stores nothing. `TestClientReadIsIdempotentAndReturnsAllRegisteredMetadata` reads a Client's registration four times with the same token. Every read is answered 200 with the same body, and the stored Client after them equals the stored Client before.

The captured passing exchange is `client-read-twice`. The conformance client registers a Client, which is not recorded, and sends the same Client Read Request twice. Both are answered 200, and the two bodies are the same. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
