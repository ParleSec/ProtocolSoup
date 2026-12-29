---
id: scimp-092
name: A bulk response reports every processed operation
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
    sections: ["3.7.3"]
assertion_text: >-
  The service provider response MUST include the result of all processed
  operations.
summary: A SCIM bulk response holds a result for every operation the service provider processed, whether it succeeded or failed.
aliases:
  - BulkResponse
  - bulk results
  - bulk response Operations
  - missing bulk operation result
---
## What this requires

RFC 7644 Section 3.7.3: "The service provider response MUST include the result of all processed operations."

Each operation the service provider processed has an entry in the `Operations` of the BulkResponse, including those that succeeded. An operation is processed when the service provider has attempted it, so the entries can be fewer than the operations sent only when the job was stopped by `failOnErrors`. The RFC describes that case: "The service provider stops processing the bulk operation and immediately returns a response to the client. The response contains the error and any successful results prior to the error."

## Why it exists

The bulk request is answered 200 whether or not operations failed, so the list of results is all the client has to go on. An operation without a result is ambiguous: it may have succeeded, failed or never been tried. The client cannot safely repeat a POST in that state, and it cannot safely leave out a DELETE.

## What non-compliance looks like

A service provider returns only the failures, to keep the response small. A client that sent three operations gets one result and has no location for the two Users that were created. Another service provider returns only the successes, and the client reports a complete import while a deactivation that failed goes unseen.

## How ProtocolSoup tests it

`runBulk` in `bulk.go` holds one result for each operation, in the order the client sent them. An operation still waiting for a `bulkId` when no further progress is possible is reported with 409, so it does not disappear from the response. Operations are left out only when `failOnErrors` stopped the job before they were performed. `handleBulk` writes the results as the `Operations` of a BulkResponse.

`TestBulkReportsEachFailure` sends eight operations, of which seven fail, and asserts eight results, each with the status expected for the operation at that position. `TestBulkStopsAtFailOnErrors` sends three DELETE operations with `failOnErrors` set to 2. The first two name unknown Users and fail. The test asserts exactly two results and, with a GET, that the User named by the third operation still exists, so the operation left out of the response is one that was not performed.

The captured passing exchange is `every-operation-reported`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with three operations, one of which fails. The response reports all three, each with its status. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
