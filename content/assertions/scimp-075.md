---
id: scimp-075
name: A deleted resource does not cause a uniqueness conflict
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
normative_level: SHOULD NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.6"]
assertion_text: >-
  In addition, the service provider SHOULD NOT consider the deleted resource
  in conflict calculation.
summary: A deleted User does not block a new User with the same userName, so the creation is not refused with a 409.
aliases:
  - uniqueness
  - 409 after DELETE
  - reuse a userName
  - recreate a deleted User
---
## What this requires

RFC 7644 Section 3.6: "In addition, the service provider SHOULD NOT consider the deleted resource in conflict calculation." It gives the case that matters most: "For example, if a User resource is deleted, a CREATE request for a User resource with the same userName as the previously deleted resource SHOULD NOT fail with a 409 error due to userName conflict."

Conflict calculation is the check for a value that is already in use, answered with 409 and the `scimType` `uniqueness`. A service provider that keeps deleted records has to leave them out of that check. The new User is a new resource, with an `id` of its own. The level is SHOULD NOT, so a service provider may depart from it only with a reason it has weighed.

## Why it exists

A client that has deleted a User sees 404 at its URI and nothing in a query. If a POST with the same `userName` then failed with 409, the client would have a conflict with a resource it cannot retrieve, find or delete. It would have no request left to send. The case is ordinary: an employee leaves and comes back, or an administrator deletes a User made by mistake and provisions it again.

## What non-compliance looks like

A client deletes a User with 204 and later sends a POST to `/Users` with the same `userName`. The service provider answers 409 with `uniqueness`, because its database still holds the row and the unique index covers it. The client does what a 409 suggests and queries for the existing User, gets `totalResults` 0, and tries the POST again. The loop ends only when somebody edits the service provider's database.

## How ProtocolSoup tests it

`userNameInUse` in `storage.go` compares the new `userName` with those in the User table, and `CreateUser` returns a conflict when one matches. `handleCreateUser` in `handlers.go` reports that as 409 with `uniqueness`. `DeleteUser` removes the row from the same table, so a deleted User takes no part in the comparison. `CreateUser` gives every User a new `id`.

`TestDeletedResourceIsGone` creates a User, deletes it, and at the end creates a User again with the same body. It asserts that the second creation is answered 201 and that the new User's `id` differs from the deleted one's.

The captured passing exchange is `user-name-of-a-deleted-user`. The conformance client deletes a User it created, and then creates a User with the same `userName`. The service provider answers 201: the deleted User is no conflict. The token request, the request that creates the first User and the request that deletes the second are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
