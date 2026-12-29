---
id: scimp-096
name: The 413 response names the limit that was exceeded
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
    sections: ["3.7.4"]
assertion_text: >-
  The returned response MUST specify the limit exceeded in the body of the
  error response.
summary: The error body of a 413 response to a SCIM bulk request says which limit was exceeded.
aliases:
  - maxOperations in the error detail
  - maxPayloadSize in the error detail
  - 413 error body
  - bulk limit exceeded
---
## What this requires

RFC 7644 Section 3.7.4: "The returned response MUST specify the limit exceeded in the body of the error response."

The status code 413 is shared by two limits, so the body has to say which one applied. The RFC's example is a SCIM error with the `status` `"413"` and this `detail`: "The size of the bulk operation exceeds the maxPayloadSize (1048576)." It names the attribute as `ServiceProviderConfig` spells it and gives its value. Section 3.12 defines no `scimType` keyword for this case, so the `detail` is where the information goes.

## Why it exists

The two limits call for different corrections. A client that sent too many operations divides the list by count. A client that sent too many bytes has to divide it by size, and if one operation is over the limit alone, dividing does not help at all. A bare 413 leaves the client to guess. The value matters as well: a client that never read the configuration, or read it before it changed, can size its next request from the error.

## What non-compliance looks like

A service provider answers 413 with an empty body, or with a page of HTML from a proxy in front of it. The client halves the number of operations and tries again. The limit it hit was the payload size, and the one Group with several thousand members is still in one of the halves, so that half fails again and again until the client gives up.

## How ProtocolSoup tests it

`handleBulk` in `bulk.go` builds the error for each limit with its name and value from the constant it has just compared against. For the size the detail is the sentence of the RFC's example. For the number of operations it says that the number of operations in the bulk request exceeds `maxOperations`, followed by 1000 in brackets. `WriteError` in `errors.go` writes both as SCIM errors, with the Error URI in `schemas` and the status as a string.

`TestBulkLimits` sends a request with 1001 operations and asserts 413 with a detail that contains `maxOperations (1000)`. It sends a second request whose payload is over the size limit and asserts 413 with a detail that contains `maxPayloadSize (1048576)`. In both cases the `status` in the body must be the string `413`.

There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal. The captured failing exchange, `limit-named-in-the-error`, is that response. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with one operation more than the `maxOperations` the service provider publishes. Each operation is a DELETE of a User that does not exist. The detail of the 413 error names `maxOperations` and its value. The token request and the request that reads the limit from `/ServiceProviderConfig` are not recorded, and the access token is revoked afterwards.
