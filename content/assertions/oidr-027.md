---
id: oidr-027
name: A successful registration answers 201 with a JSON document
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
    sections: ["3.2"]
assertion_text: >-
  A successful response SHOULD use the HTTP 201 Created status code and return
  a JSON document [RFC8259] using the application/json content type with the
  following fields and the Client Metadata parameters as top-level members of
  the root JSON object:
summary: A successful registration is answered 201 Created with application/json, and the issued values and the Client Metadata are top-level members of one object.
aliases:
  - Client Registration Response
  - 201 Created
  - application/json
---
## What this requires

Section 3.2: "A successful response SHOULD use the HTTP 201 Created status code and return a JSON document [RFC8259] using the application/json content type with the following fields and the Client Metadata parameters as top-level members of the root JSON object:"

The fields the sentence introduces are `client_id`, `client_secret`, `registration_access_token`, `registration_client_uri`, `client_id_issued_at` and `client_secret_expires_at`. They sit in the same JSON object as the Client Metadata, not in a wrapper.

This OpenID Provider also sends `Cache-Control: no-store`, as the specification's example does, because the body holds a secret.

## Why it exists

A registration creates something, and 201 says so. One flat JSON object lets a Client read its `client_id` and its registered metadata with the same code, at any provider.

## What non-compliance looks like

A server answers 200 with the credentials under a `client` member and the metadata under `metadata`. A library that follows the specification finds no `client_id` at the top level.

## How ProtocolSoup tests it

`handleRegister` in `registration.go` calls `writeRegistrationResponse` with 201, which sets `application/json`. `TestSuccessfulRegistrationAnswers201WithAJSONDocument` registers a Client and checks the status, the media type, that the body is a JSON document, and that the six response fields and nine Client Metadata members are top-level members of it.

The captured passing exchange is `registration-response`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris and a client_name. The Client Registration Endpoint answers 201 Created with the Content-Type application/json, and client_id and the Client Metadata are top-level members of the body. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
