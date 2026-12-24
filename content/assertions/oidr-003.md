---
id: oidr-003
name: grant_types cover the registered response_types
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  The following table lists the correspondence between response_type values
  that the Client will use and grant_type values that MUST be included in the
  registered grant_types list:
summary: "Each registered response_type needs its grant types in grant_types: code needs authorization_code, the id_token and token types need implicit, the hybrid types need both."
aliases:
  - grant_types
  - response_types
  - invalid_client_metadata
---
## What this requires

Section 2: "The following table lists the correspondence between response_type values that the Client will use and grant_type values that MUST be included in the registered grant_types list:"

The table that follows the sentence has six rows. `code` needs `authorization_code`. `id_token` and `id_token token` need `implicit`. `code id_token`, `code token` and `code id_token token` need both `authorization_code` and `implicit`.

A Client that leaves `grant_types` out is given the grant types its `response_types` need, and the Client Registration Response states them. A Client that sends `grant_types` without one the table calls for is refused.

## Why it exists

The two members describe the same thing from two sides. A registration whose `response_types` say the Client will take an ID Token from the Authorization Endpoint while its `grant_types` say it uses only the Authorization Code grant contradicts itself, and the server would have to guess which half to enforce.

## What non-compliance looks like

A server registers `response_types` `["code id_token"]` with `grant_types` `["authorization_code"]` and returns both unchanged. The Client's stated grant types no longer describe what it is allowed to do.

## How ProtocolSoup tests it

`normalizeResponseAndGrantTypes` in `registration_validate.go` works out the grant types the registered `response_types` need and returns `invalid_client_metadata` when `grant_types` lacks one. `TestRegisteredGrantTypesCoverTheRegisteredResponseTypes` takes each row of the table. It registers the `response_type` with the grant types of that row and gets 201 with them in the response. It then leaves each required grant type out in turn, with `refresh_token` in its place, and gets 400 `invalid_client_metadata` every time.

The captured passing exchange is `hybrid-response-type-with-both-grant-types`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with response_types code id_token and grant_types authorization_code and implicit. The Client Registration Endpoint answers 201 Created and returns both grant types. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `hybrid-response-type-without-implicit`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with response_types code id_token and grant_types authorization_code alone. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
