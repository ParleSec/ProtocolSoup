---
id: scimp-007
name: An error status is in the status code and in the body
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.2"]
assertion_text: >-
  Error status codes SHOULD be transmitted via the HTTP status code of the
  response (if possible) and SHOULD also be specified in the body of the
  response (see Section 3.12).
summary: A SCIM error carries its status twice, in the HTTP status code of the response and in the status attribute of the JSON body.
aliases:
  - SCIM error status
  - status as a JSON string
  - urn:ietf:params:scim:api:messages:2.0:Error
  - 404 error body
---
## What this requires

RFC 7644 Section 3.2: "Error status codes SHOULD be transmitted via the HTTP status code of the response (if possible) and SHOULD also be specified in the body of the response (see Section 3.12)."

Section 3.12 fixes the form of the body and is stricter about it: "In addition to returning an HTTP response code, implementers MUST return the errors in the body of the response in a JSON format, using the attributes described below." The first of those attributes is `status`: "The HTTP status code (see Section 6 of [RFC7231]) expressed as a JSON string. REQUIRED." So a service provider that refuses a request sets the HTTP status code, and sends an error message whose `status` holds the same code as a string, `"404"` and not `404`. The message is identified by the schema URI `urn:ietf:params:scim:api:messages:2.0:Error`.

## Why it exists

An HTTP client library, a proxy and a retry policy look at the status code of the response and not at the body. If the code says success, they treat a refusal as success. The body serves the code that handles the SCIM message. It can be logged or passed on without the HTTP response it came in, and it holds the `scimType` and `detail` that say what was wrong. With the status in both places, and equal, neither reader depends on the other.

## What non-compliance looks like

A service provider answers a GET for a User that does not exist with 200 and an error message in the body. A client that checks only the status code parses the body as a User, finds no `id` or `userName`, and stores an empty record. In the opposite case the status code is 404 and the body is an HTML page or empty, so a client that decodes the error message fails on the decoding and reports a parse error instead of a missing User.

## How ProtocolSoup tests it

Every SCIM error goes through `WriteError` in `errors.go`. It writes the HTTP status code from the error's `Status` and puts the same number in the body as a string, so the two cannot differ. The handlers in `handlers.go` call it for each refusal, and `handleNotFound` and `handleMethodNotAllowed` use it for a path or a method that no endpoint takes.

`TestUnknownEndpointsAnswerWithSCIMErrors` sends three requests that no operation serves. `GET /scim/v2/Widgets` is answered 404, `GET /scim/v2/Me` is answered 501, and a POST to the location of an existing User is answered 405. For each, the test asserts the HTTP status code and a `status` in the JSON body that is the same code as a string.

The captured failing exchange is `status-in-code-and-body`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a GET for a User that does not exist. The service provider answers with the status code 404, and the `status` of the error in the body is `"404"` too. The token request is not recorded. There is no captured passing exchange: the requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchange is that response.
