---
id: scimp-084
name: A failed bulk operation's response is a SCIM error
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
  status The HTTP response status code for the requested operation. When
  indicating an error, the "response" attribute MUST contain the detail error
  response as per Section 3.12.
summary: The response of a failed SCIM bulk operation is a SCIM error with the Error schema URI, a status and, where one applies, a scimType.
aliases:
  - bulk operation status
  - SCIM error in a bulk response
  - scimType in a bulk response
  - urn:ietf:params:scim:api:messages:2.0:Error
---
## What this requires

RFC 7644 Section 3.7 defines the sub-attributes of `Operations`. Its entry for `status` reads: "status The HTTP response status code for the requested operation. When indicating an error, the "response" attribute MUST contain the detail error response as per Section 3.12."

Section 3.12 defines that error. "Error responses are identified using the following "schema" URI: "urn:ietf:params:scim:api:messages:2.0:Error"." Its `status` attribute is "The HTTP status code (see Section 6 of [RFC7231]) expressed as a JSON string. REQUIRED." It may also carry a `scimType`, the detail error keyword, and a `detail`, a message for people. So a failed operation holds two statuses that agree: one on the operation and one inside its `response`. The examples in Section 3.7.3 show both as strings.

## Why it exists

A client already has code that reads SCIM errors from single requests. If a failed bulk operation carries the same object, that code serves both cases. The `scimType` is what makes an error usable by a program: 400 covers several faults, and `invalidValue`, `invalidPath` and `mutability` tell the client which one occurred. A free-form error inside the bulk response would leave the client matching text.

## What non-compliance looks like

A service provider reports a failed operation with `response` set to a string such as `duplicate user`, or to an object in a format of its own with a `message` member. The client looks for `scimType` `uniqueness` to decide that the User already exists and should be linked. It finds none, treats the failure as an unknown fault and sends the same POST again on the next run.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` performs each operation through the resource handlers, whose errors are written by `WriteError` in `errors.go`: the Error URI in `schemas`, the status as a string, the `detail`, and the `scimType` where there is one. That body becomes the `response` of the operation. `bulkFailure` builds the same structure for an operation that is refused before it reaches a handler.

`TestBulkReportsEachFailure` sends nine operations and checks the error of the eight that fail. A POST with a `userName` already in use is 409 `uniqueness`. A DELETE of an unknown User is 404 with no `scimType`. A POST without a `bulkId` is 400 `invalidValue`, and so is a Group whose member refers to a `bulkId` no operation defines. The method GET, the path `/Bulk` and the path `/Devices/1` are each 400 `invalidSyntax`. A PUT with a stale `version` is 412 with no `scimType`. Each error must name the Error URI, and no other, in `schemas`, repeat the status of its operation and carry a `detail`.

There is no captured passing exchange, because the requirement constrains the response to something the service provider refuses, and every exchange that shows it is a refusal. The captured failing exchange, `failed-operation-with-a-scim-error`, is that response. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with two operations that create a User with the same `userName`. The `response` of the second is a SCIM error: it names the Error URI, the `status` `"409"` and the `scimType` `uniqueness`. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards.
