---
id: scimp-077
name: A bulk request carries Operations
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
    sections: ["3.7"]
assertion_text: >-
  Operations Defines operations within a bulk job. Each operation corresponds
  to a single HTTP request against a resource endpoint. REQUIRED.
summary: A SCIM bulk request has to carry Operations, a list in which each member stands for one HTTP request to a resource endpoint.
aliases:
  - BulkRequest
  - Operations is required
  - POST /Bulk
  - bulk request without Operations
---
## What this requires

RFC 7644 Section 3.7 defines the attributes of a bulk message in a list. The entry for the one that holds the work reads: "Operations Defines operations within a bulk job. Each operation corresponds to a single HTTP request against a resource endpoint. REQUIRED."

The first word is the attribute's name, and the rest is its definition. `Operations` is a complex multi-valued attribute, so it is an array of JSON objects, each with a `method`, a `path` and, depending on the method, a `bulkId` and `data`. The section says that "Unless otherwise specified, each attribute below is present in both bulk requests and bulk responses." A client therefore has to send `Operations`, and a service provider returns one with the results. A request without it does not fit the message's schema, and Table 9 has `invalidSyntax` for a body that "did not conform to the request schema".

## Why it exists

`Operations` is the bulk job. The other attribute the section defines for the request, `failOnErrors`, only says when to stop. A request that lacks `Operations` is a client's mistake, such as a misspelt member name, and has to be reported as one. The second sentence matters as well: because each operation corresponds to a single HTTP request, it is subject to the same rules and gets the same status code as that request would on its own.

## What non-compliance looks like

A client sends its list under `operations` nested in another object, or leaves it out. The service provider finds nothing to do and answers 200 with an empty BulkResponse. The client reads the 200 as success and marks a batch of Users as provisioned, although none was created. In the other direction, a service provider that runs operations by a separate path skips the validation a single POST gets, and a bulk job stores a User that `/Users` would have refused.

## How ProtocolSoup tests it

`handleBulk` in `bulk.go` answers a request with no `Operations`, or an empty list, with 400 and the `scimType` `invalidSyntax` before it performs anything. `runBulkOperation` then sends each operation through the same handlers a single request reaches, with the bulk request's `Authorization` header.

`TestBulkLimits` sends a bulk request with the right schema URI and no `Operations` and asserts 400. It also sends one without `schemas`, answered 400, and one over each published limit, 1001 operations and a payload above 1048576 bytes, each answered 413. `TestBulkOperationNeedsItsMembers` sends five operations that each lack a member they need. It asserts 200 for the bulk request, five results, and 400 for each operation.

The captured passing exchange is `bulk-with-operations`. The conformance client sends a bulk request whose `Operations` holds one operation, which creates a User. The service provider answers 200, and the operation has the status 201. The token request and the clean-up are not recorded. The captured failing exchange is `bulk-without-operations`. The client sends a bulk request that names the BulkRequest URI and has no `Operations`, and the service provider answers 400. The token request is not recorded.
