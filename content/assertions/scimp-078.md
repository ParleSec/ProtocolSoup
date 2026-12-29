---
id: scimp-078
name: A bulk operation names its HTTP method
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
  method The HTTP method of the current operation. Possible values are "POST",
  "PUT", "PATCH", or "DELETE". REQUIRED.
summary: Every operation in a SCIM bulk request names its HTTP method, which is POST, PUT, PATCH or DELETE.
aliases:
  - bulk operation method
  - invalidSyntax
  - GET in a bulk request
  - bulk operation without a method
---
## What this requires

RFC 7644 Section 3.7 lists the sub-attributes of `Operations`. The first is `method`: "method The HTTP method of the current operation. Possible values are "POST", "PUT", "PATCH", or "DELETE". REQUIRED."

A client has to put a `method` on each operation, and it can be one of those four only. GET is not among them, so a bulk request cannot be used to read resources. A service provider has nothing to perform for an operation with no `method` or another value, and reports it as failed in that operation's result. Section 3.7.3 shows such a result, with a `status` of `400` and an error whose `scimType` is `invalidSyntax`.

## Why it exists

The method decides what the operation does and what else it must carry: a `bulkId` for a POST, `data` for all but DELETE, and a path to a type or to a single resource. It cannot be inferred. An operation with the path of a User and no `data` might be a DELETE or a PATCH with its body missing, and a wrong guess removes an account. Making the member mandatory means that the service provider never has to guess.

## What non-compliance looks like

A client drops `method` from an operation by mistake. A service provider that falls back to a default performs a POST or a DELETE nobody asked for. One that refuses the whole bulk request with 400 throws away the valid operations next to it, although the section says that it "MUST continue performing as many changes as possible and disregard partial failures." One that skips the operation silently returns fewer results than the client sent, and the client cannot match them up.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` upper-cases the `method` and compares it with the four values. Anything else, including no value, becomes a result with the status 400 and the `scimType` `invalidSyntax`, and the operation is not sent to a handler. The other operations go on.

`TestBulkOperationNeedsItsMembers` sends five incomplete operations. The first has the path of a User and no `method`. The test asserts 200 for the bulk request and 400 `invalidSyntax` for that operation, and afterwards retrieves the User with 200 to show that nothing was done to it. `TestBulkReportsEachFailure` sends eight operations, one of which has the method GET and the path `/Users`. That one is reported with 400 `invalidSyntax`, and the last operation, a valid PATCH, is still performed and has the status 200.

The captured passing exchange is `operation-with-a-method`. The conformance client sends a bulk request whose operation has the method POST. The service provider answers 200, and the operation has the status 201. The token request and the clean-up are not recorded. The captured failing exchange is `operation-without-a-method`. The client sends a bulk request whose operation has a path and no method. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the `scimType` `invalidSyntax`. The token request is not recorded.
