---
id: scimp-103
name: The status of an error response is a JSON string
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.12"]
assertion_text: >-
  status The HTTP status code (see Section 6 of [RFC7231]) expressed as a JSON
  string. REQUIRED.
summary: The status attribute of a SCIM error response is required and holds the HTTP status code as a JSON string, not a number.
aliases:
  - status as a string
  - error status attribute
  - "SCIM error \"404\""
  - ErrorResponse status type
---
## What this requires

RFC 7644 Section 3.12 defines the attributes of an error response, and the first is: "status The HTTP status code (see Section 6 of [RFC7231]) expressed as a JSON string. REQUIRED."

Two things follow. The attribute is always there, while `scimType` and `detail` are both marked OPTIONAL. And its value is quoted: the error for a missing resource carries `"status": "404"`, as the section's own example shows, and never the bare number. The value is the HTTP status code of the response, so the body and the status line have to agree.

## Why it exists

The body of an error can be separated from the status line it arrived with. A client logs it, passes it to a queue, or reads it as the `response` of one operation inside a bulk response, whose own HTTP status is 200. `status` keeps the outcome with the message. The JSON type matters because many clients decode into typed structures. A number where a string is declared fails the whole decode, and the client loses the `scimType` and `detail` along with it.

## What non-compliance looks like

A service provider serialises its integer status code straight into the body and sends `"status": 404`. A client whose error type declares a string raises a parse error on every failure, and what its operator sees is a decoding exception in place of the reason the request was refused. Another service provider omits `status` because the status line already has it, and a client that reads only the stored body cannot tell a 404 from a 409.

## How ProtocolSoup tests it

`ErrorResponse` in `resources.go` declares `Status` as a string with no `omitempty`, so it is always serialised. `WriteError` in `errors.go` sets the status line and formats the same code into that member, so the two cannot differ.

`TestUnknownEndpointsAnswerWithSCIMErrors` decodes each error body without converting types and compares `status` with a string. It asserts `404` for a GET to `/scim/v2/Widgets`, `501` for a GET to `/scim/v2/Me` and `405` for a POST to the URI of a User, each equal to the HTTP status of its response. A JSON number would fail the comparison.

The captured failing exchange is `status-as-a-json-string`. The conformance client, with an access token for the seeded SCIM client, sends a GET for a User that does not exist. The `status` of the error in the body is the JSON string `"404"`, not a number. The token request is not recorded, and the access token is revoked afterwards. There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal.
