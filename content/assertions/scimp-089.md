---
id: scimp-089
name: Circular bulkId references are resolved or answered with 409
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
    sections: ["3.7.1"]
assertion_text: >-
  The service provider MUST try to resolve circular cross-references between
  resources in a single bulk job but MAY stop after a failed attempt and
  instead return HTTP status code 409 (Conflict).
summary: A service provider tries to resolve bulk operations that refer to each other in a circle, and may answer 409 (Conflict) when the attempt fails.
aliases:
  - circular bulkId reference
  - 409 Conflict in a bulk response
  - circular cross-reference
  - bulk manager circle
---
## What this requires

RFC 7644 Section 3.7.1: "The service provider MUST try to resolve circular cross-references between resources in a single bulk job but MAY stop after a failed attempt and instead return HTTP status code 409 (Conflict)."

A circle arises when resources created in the same request refer to each other by `bulkId`, so that none can be created first with all its references filled in. The RFC's example is two Groups, each with the other as a member. The attempt is mandatory and success is not. A service provider that has tried and failed may answer 409. One that detects a circle and refuses it without trying does not conform.

## Why it exists

Ordering the operations solves an ordinary reference: create the User, then the Group. A circle has no such order. It does have a solution, which is to create one resource without its reference, use the `id` that gives, and fill in the reference afterwards. Only the service provider can do that inside the job, because the client has no `id` until the response arrives. The permission to stop bounds the work, and the fixed status tells the client that the references are the problem.

## What non-compliance looks like

A service provider sorts the operations by dependency, finds a circle and answers 400 for every operation in it. Another waits for a `bulkId` that will never be resolved until the request times out. A third creates the first resource with the literal text `bulkId:b` as a reference and reports 201, and the client finds out when something later follows that reference.

## How ProtocolSoup tests it

When a pass over the operations makes no progress, `runBulk` in `bulk.go` uses `inBulkCircle` to find a POST that waits on itself. It creates that resource with the references removed by `withoutBulkReferences`, which gives it an `id`, and carries on. `completeBulkCreate` later replaces the resource with its full data. If the circle cannot be closed, the resource created for the attempt is deleted and its operation is reported with 409.

`TestBulkResolvesCircularReferences` creates three Users, each with the next as its manager and the last with the first. It asserts three results with the status 201, and with GET that each `manager.value` is the `id` of the right User. It then sends two Groups that are each other's member. Members of a Group here are Users only, so this circle cannot be closed. The test asserts 409 without a location for the first, 400 for the second, and that no Group is left behind.

The captured passing exchange is `circle-of-references-resolved`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request that creates three Users. Each names the next as its manager by `bulkId`, and the last names the first, so no operation can be performed before another. Every operation has the status 201. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards.

The captured failing exchange is `circle-that-cannot-be-resolved`. The client sends a bulk request that creates two Groups, each with the other as its member by `bulkId`. This service provider keeps Users alone as members of a Group, so neither Group can be the member of the other and it cannot resolve the circle. It answers 200 for the bulk request, reports 409 for the operation it attempted and creates neither Group. The token request is not recorded, and the access token is revoked afterwards.
