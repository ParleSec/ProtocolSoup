---
id: oidr-038
name: A successful read answers 200 with a JSON document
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
    sections: ["4.3"]
assertion_text: >-
  A successful response SHOULD use the HTTP 200 OK status code and return a
  JSON document [RFC8259] using the application/json content type with the
  Client Metadata values as top-level members of the root JSON object.
summary: A successful read is answered 200 OK with application/json, and the Client Metadata values are top-level members of one object.
aliases:
  - Client Read Response
  - 200 OK
  - application/json
---
## What this requires

Section 4.3: "A successful response SHOULD use the HTTP 200 OK status code and return a JSON document [RFC8259] using the application/json content type with the Client Metadata values as top-level members of the root JSON object."

The read response has the shape of the Client Registration Response: one JSON object with the metadata at the top level. This OpenID Provider sends it with `Cache-Control: no-store`, since it holds the client secret.

## Why it exists

A Client reads its registration with the code that read its registration response. Two shapes for the same record would need two parsers.

## What non-compliance looks like

A server answers the read with 200 and a body wrapped in an envelope, or with a content type of `text/plain`.

## How ProtocolSoup tests it

The GET branch of `handleRegisterClient` in `registration.go` uses `writeRegistrationResponse` with 200. `TestClientReadIsIdempotentAndReturnsAllRegisteredMetadata` checks that the read is answered 200, that its media type is `application/json`, and that each member of the Client Registration Response other than the Registration Access Token is a top-level member of the body.

The captured passing exchange is `client-read-response`. The conformance client registers a Client, which is not recorded, and sends a Client Read Request. The response is 200 OK with the Content-Type application/json, and client_id and the Client Metadata are top-level members of the body. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
