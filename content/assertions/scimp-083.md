---
id: scimp-083
name: A failed bulk operation carries its response body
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.7"]
assertion_text: >-
  response The HTTP response body for the specified request operation. When
  indicating a response with an HTTP status other than a 200-series response,
  the response body MUST be included.
summary: When an operation in a SCIM bulk request fails, its result includes the HTTP response body a single request would have received.
aliases:
  - bulk operation response
  - bulk error body
  - failed bulk operation
  - BulkResponse error
---
## What this requires

RFC 7644 Section 3.7 defines the sub-attributes of `Operations`. Its entry for `response` reads: "response The HTTP response body for the specified request operation. When indicating a response with an HTTP status other than a 200-series response, the response body MUST be included."

For each operation whose `status` is outside the 200 series, the service provider puts in `response` the body that operation was answered with. For an operation that succeeded the attribute is optional: "For normal completion, the server MAY elect to omit the response body." The entry for `status` in the same list says what the body is when there is an error, a SCIM error as Section 3.12 defines it.

## Why it exists

A bulk job that contains failures is still answered with 200, so the outer response tells the client nothing about them. The `status` of an operation gives a number, and a number is often not enough to act on. A 400 may mean a malformed value, a missing attribute or a bad path, and a client corrects each in a different way. With a single request the client would read the error body. The rule keeps that body available when the request is one of many.

## What non-compliance looks like

A client sends a hundred operations, and one result comes back as `{"method":"POST","bulkId":"u42","status":"400"}` with nothing else. The client can log that u42 failed and cannot say why. Its operator has to send the operation again as a single request to see the error, or the client retries the same data on every run and fails each time.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` sends each operation through the same handlers as a single request and records the answer. When the status is outside the 200 series, it copies the recorded body into `response` unchanged. An operation refused before it reaches a handler, such as one with no `bulkId`, gets its body from `bulkFailure`. An operation that succeeded is reported without `response`.

`TestBulkReportsEachFailure` sends nine operations in one request, eight of which fail. The bulk request is answered 200 with nine results. For each failure the test reads `response` and asserts that its `schemas` holds the Error URI alone, that its `status` equals the status of the operation, that its `scimType` is the one expected or is absent, and that it has a `detail`. The failures cover 409 `uniqueness`, 404, 412, and 400 with `invalidValue` or `invalidSyntax`.

There is no captured passing exchange. The requirement constrains the response to something the service provider refuses, so every exchange that shows it is a refusal. The captured failing exchange, `failed-operation-with-its-response`, is that response. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with two operations that create a User with the same `userName`. The second has the status 409, and it carries a `response`, the body a single request would have been answered with. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards.
