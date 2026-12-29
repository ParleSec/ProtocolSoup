---
id: scimp-079
name: A bulk POST operation carries a bulkId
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
  bulkId The transient identifier of a newly created resource, unique within a
  bulk request and created by the client. The bulkId serves as a surrogate
  resource id enabling clients to uniquely identify newly created resources in
  the response and cross-reference new resources in and across operations
  within a bulk request. REQUIRED when "method" is "POST".
summary: A POST operation in a SCIM bulk request carries a bulkId, the client's own temporary identifier for the resource it creates.
aliases:
  - bulkId
  - bulkId is required for POST
  - bulk temporary identifier
  - bulk create without bulkId
---
## What this requires

RFC 7644 Section 3.7 lists the sub-attributes of `Operations`, and this is the entry for `bulkId`: "bulkId The transient identifier of a newly created resource, unique within a bulk request and created by the client. The bulkId serves as a surrogate resource id enabling clients to uniquely identify newly created resources in the response and cross-reference new resources in and across operations within a bulk request. REQUIRED when "method" is "POST"."

The client chooses the value and has to give each POST operation its own. The service provider sends it back: "The service provider MUST return the same "bulkId" together with the newly created resource." Another operation can refer to the new resource by writing the value after the literal `bulkId:`, as in `bulkId:qwerty`. PUT, PATCH and DELETE operations name an existing resource in `path` and do not need one.

## Why it exists

The service provider assigns the `id` of a new resource, so the client does not know it when it writes the request. In a single POST the answer belongs to the request. In a bulk response there may be hundreds of results, and the service provider may have reordered the work. The `bulkId` ties each result to the User or Group the client meant. It is also the only way to put a new User into a new Group in one request, since neither has an `id` yet.

## What non-compliance looks like

A client sends two POST operations without a `bulkId`. The service provider performs them in an order of its own and returns two results with nothing to tell them apart but a location. The client has to guess which `id` belongs to which person, or query for each. A wrong guess attaches one employee's later updates to another's account.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` reports a POST operation with no `bulkId` with the status 400 and the `scimType` `invalidValue`, and does not create the resource. A result carries the `bulkId` of its operation. `runBulk` checks that the value is unique within the request: a POST operation whose `bulkId` an earlier POST operation has is reported with 400 `invalidValue` and not performed, and a reference to that `bulkId` means the resource of the first.

`TestBulkReportsEachFailure` sends nine operations. The third is a POST to `/Users` with a complete User and no `bulkId`, and the test asserts that its result has the status 400 and an error with `invalidValue`. `TestBulkOperationNeedsItsMembers` sends five incomplete operations. Its one POST has a `bulkId` and no `data`, and is reported with 400 `invalidValue`, which shows that a `bulkId` alone does not make a POST operation complete. `TestBulkIdIsUniqueWithinARequest` sends two POST operations that create different Users under one `bulkId`, and then a Group whose member refers to it. It asserts 201, 400 `invalidValue` without a location, and 201. A query finds the first User alone, and a GET of the Group shows that User as its member.

The captured passing exchange is `post-operation-with-a-bulk-id`. The conformance client sends a bulk request whose POST operation carries a `bulkId`. The service provider answers 200, and the operation has the status 201. The token request and the clean-up are not recorded. There are two captured failing exchanges. In `post-operation-without-a-bulk-id`, the client sends a bulk request whose POST operation carries a User and no `bulkId`. The service provider answers 200 for the bulk request and reports the operation with the status 400. In `bulk-id-used-twice`, it sends two POST operations that carry the same `bulkId`. The service provider answers 200 for the bulk request, performs the first operation and reports the second with the status 400 and the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
