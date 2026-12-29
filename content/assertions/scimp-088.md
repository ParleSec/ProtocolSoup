---
id: scimp-088
name: Reordered bulk operations give the same result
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
  A SCIM service provider MAY elect to optimize the sequence of operations
  received (e.g., to improve processing performance). When doing so, the
  service provider MUST ensure that the client's intent is preserved and the
  same stateful result is achieved as for non-optimized processing.
summary: A service provider may reorder the operations of a SCIM bulk job only if the outcome is the one the client's sequence was meant to produce.
aliases:
  - bulk operation order
  - reorder bulk operations
  - bulkId forward reference
  - bulk processing sequence
---
## What this requires

RFC 7644 Section 3.7: "A SCIM service provider MAY elect to optimize the sequence of operations received (e.g., to improve processing performance). When doing so, the service provider MUST ensure that the client's intent is preserved and the same stateful result is achieved as for non-optimized processing."

Reordering is a choice; the obligation applies to a service provider that makes it. The RFC gives the case that goes wrong most easily: "For example, before a "User" can be added to a "Group", they must first be created. Processing these requests out of order might result in a failure to add the new "User" to the "Group"." A service provider that runs operations in parallel, or groups them by resource type, has to find such dependencies first and respect them.

This service provider changes the order in one case: a POST is performed before an earlier operation that refers by `bulkId` to the resource it creates. It does not reorder for performance.

## Why it exists

A client writes a bulk job as a sequence and reasons about its result as one: create the User, add it to the Group, then change it. If the service provider ran the parts in another order, the same request could succeed on one run and fail on the next, or leave a different value in an attribute that two operations write. The rule allows the optimisation and keeps its effect out of the result.

## What non-compliance looks like

A service provider handles all the Group operations of a job on one worker and all the User operations on another. A request that creates a User and then a Group with that User as a member reports 201 for the User and 400 for the Group, because the Group was processed before the User existed. The client sent a valid job and sees a failure that depends on timing.

## How ProtocolSoup tests it

`runBulk` in `bulk.go` performs the operations in the order they were sent. When one refers by `bulkId` to a resource that a later POST creates, its `attempt` function performs that POST first, in the place of the operation that needs it, and then the operation itself. The operations between the two do not overtake it. Operations that refer to each other in a circle are resolved at the turn of the first operation that waits on one of them: `breakCircle` creates one resource of the circle without its references, the others are created with that resource's `id`, and the first then receives its references. The operations after that turn do not overtake it either. The results are returned in the order of the request.

`TestBulkResolvesBulkIdReferences` puts the dependency the wrong way round. Its first operation creates a Group with the member `bulkId:u1`, its second creates that User, and its third is a PATCH to `/Users/bulkId:u1`. The test asserts the statuses 201, 201 and 200 in that order, that a GET of the Group returns one member whose value is the User's `id`, and that a GET of the User returns the `title` the PATCH added.

`TestBulkKeepsTheOrderOfOperations` checks that an operation with such a reference keeps its place. It creates a Group, adds a member `bulkId:u` to it with PATCH, removes `members` with a second PATCH, and creates the User u last. It asserts the statuses 201, 200, 200 and 201, version 2 of the Group for the add and version 3 for the remove, and that a GET of the Group shows no members. Had the add been left until after the User's own place in the list, the Group would have kept the member.

`TestBulkKeepsTheOrderAcrossACircle` does the same where the member is one of two Users that name each other as `manager`. It asserts the statuses 201, 200, 200, 201 and 201, versions 2 and 3 of the Group for the add and the remove, no members in a GET of the Group, and that each User of the circle has the other as its manager.

The captured passing exchange is `reference-to-a-later-operation`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request whose first operation creates a Group with the member `bulkId:user` and whose second creates that User. The service provider performs the second first, so both have the status 201. The client then retrieves the Group, and its member is the User. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider does, and no request a client sends is refused under it.
