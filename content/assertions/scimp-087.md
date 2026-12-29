---
id: scimp-087
name: A bulk result repeats the operation's bulkId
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
  The service provider MUST return the same "bulkId" together with the newly
  created resource.
summary: A service provider repeats the client's bulkId in the result of the bulk operation that created the resource.
aliases:
  - bulkId
  - bulkId in the response
  - match bulk results to operations
  - map bulkId to id
---
## What this requires

RFC 7644 Section 3.7: "The service provider MUST return the same "bulkId" together with the newly created resource."

The client chooses a `bulkId` for each POST operation, "The transient identifier of a newly created resource, unique within a bulk request and created by the client." The service provider copies it, unchanged, into the result of that operation, beside the `location` of the resource. The RFC says what the client does with it: "The "bulkId" can then be used by the client to map the service provider id with the "bulkId" of the created resource." A service provider therefore must not normalise the value, replace it or issue one of its own.

## Why it exists

When a client creates resources in bulk, it has no `id` for any of them until the response arrives. The `bulkId` is the only name both sides have for a resource that did not exist when the request was sent. Counting positions in the array is not a safe substitute. The RFC lets the service provider optimise the sequence of operations, and a job that stops at `failOnErrors` returns fewer results than it was sent.

## What non-compliance looks like

A client creates three Users with the `bulkId` values a, b and c. The service provider answers 200 with three results that have a `location` and no `bulkId`, listed in the order it finished them. The client pairs them by position and stores the wrong `id` against two of its accounts. When one of those people leaves, the deactivation goes to someone else's User.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` copies the `bulkId` of the operation into its result, for a success and for an error alike, and so do `bulkFailure` and `completeBulkCreate`, the two other places where a result is built. `runBulk` also returns the results in the order the client sent the operations, whatever order it performed them in.

`TestBulkResolvesBulkIdReferences` sends a bulk request that creates a Group under the `bulkId` g1 and a User under u1, followed by a PATCH of that User. The Group refers to the User, so the User is created first. The test asserts that the first result has the `bulkId` g1 and the second u1, each with the status 201. It takes the `id` from the location in the result for u1 and asserts that a GET of the Group lists that `id` as its member, so the `bulkId` and the location belong to the same resource.

The captured passing exchange is `bulk-id-returned`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request that creates a User under the `bulkId` `capture`. The operation of the response carries the same `bulkId`, with the location of the User. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
