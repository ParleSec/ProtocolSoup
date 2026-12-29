---
id: scimp-090
name: A bulkId reference is replaced with the resource id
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
    sections: ["3.7.2"]
assertion_text: >-
  The service provider MUST replace the string "bulkId:qwerty" with the
  permanent resource id once created.
summary: A service provider replaces each bulkId reference in a SCIM bulk request with the permanent id of the resource once it is created.
aliases:
  - "bulkId:qwerty"
  - bulkId reference
  - add a new User to a new Group in bulk
  - resolve bulkId to id
---
## What this requires

RFC 7644 Section 3.7.2: "The service provider MUST replace the string "bulkId:qwerty" with the permanent resource id once created."

The value `qwerty` is the RFC's example. The general form is given just before: "The "bulkId" attribute value must be prepended with the literal "bulkId:"; e.g., if the bulkId is 'qwerty', the value is "bulkId:qwerty"." A client gives a POST operation a `bulkId` and uses the prefixed form wherever another operation needs the `id` of that resource. The service provider creates the resource, issues its `id`, and puts that `id` in place of the string before it stores anything that refers to it. A later GET shows the `id`, and the `bulkId` appears nowhere in the stored resource.

## Why it exists

The service provider issues the `id`, so a client cannot know it while it writes the request. The RFC describes the case: "In order to add the new "User" to the "Group", the client must use the surrogate id attribute, "bulkId", to reference the User." Without the replacement a client would need one request to create the User, a second to create the Group with the `id` from the first response, and a bulk job could carry only resources with no relation to each other.

## What non-compliance looks like

A service provider stores the Group as sent and reports 201 for both operations. A GET of the Group then returns a member whose `value` is `bulkId:qwerty`. The new User has no access through the Group, and the client, which has two successes on record, does not look again. When the client compares memberships on its next run, it finds a member it does not recognise and a User that is missing.

## How ProtocolSoup tests it

`runBulk` in `bulk.go` keeps a map from each `bulkId` to the `id` of the resource it created. Before it performs an operation, its `resolve` function replaces every reference in the operation's path and in its `data`. When a reference has no `id` yet, the POST operation that defines the `bulkId` is performed first, and then the operation that refers to it. One that refers to a `bulkId` no POST operation of the request defines is refused with 400 `invalidValue`.

`TestBulkResolvesBulkIdReferences` creates a Group with the member `bulkId:u1`, then the User with the `bulkId` u1, and then sends a PATCH to `/Users/bulkId:u1`. It asserts 201, 201 and 200. It takes the User's `id` from its location, asserts that a GET of the Group returns one member with that `id` as its value, and asserts that the PATCH reached the same User.

The captured passing exchange is `bulk-id-replaced-with-the-id`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request that creates a User under the `bulkId` `user` and then a Group with the member `bulkId:user`. Both operations have the status 201. The client then retrieves the Group, and the value of its member is the `id` the service provider issued for the User. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider does, and no request a client sends is refused under it.
