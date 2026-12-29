---
id: scims-021
name: An id is stable and is not reassigned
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
  - rfc: RFC 7643
    sections: ["3.1"]
assertion_text: >-
  It MUST be a stable, non-reassignable identifier that does not change when
  the same resource is returned in subsequent requests.
summary: The id of a SCIM resource stays the same in every response for as long as the resource exists, and is not given to another resource.
aliases:
  - stable resource id
  - non-reassignable identifier
  - id after PUT
  - id reuse after DELETE
---
## What this requires

RFC 7643 Section 3.1, on `id`: "It MUST be a stable, non-reassignable identifier that does not change when the same resource is returned in subsequent requests."

There are two duties here. The `id` a service provider returns when it creates a resource is the one it returns in every later representation, after a PUT or a PATCH as much as in a GET. And an `id` that has belonged to one resource is not handed to another, even after the first is deleted. The attribute has a mutability of `readOnly`, so a client cannot move it either. For PUT, RFC 7644 Section 3.5.1 says of `readOnly` attributes: "Any values provided SHALL be ignored."

## Why it exists

The `id` is the last segment of the resource's URI, and a client stores it as its link between a person in its own directory and the User it provisioned. If the `id` changes, that link breaks and the client can no longer update or deprovision the account. If the `id` is reassigned, the link still works and points at somebody else. A client that retries a DELETE, or sends an update late, then acts on a different person's User.

## What non-compliance looks like

A service provider derives the `id` from the `userName`. A PUT that renames the User returns a different `id`, and the client's next request to the URI it stored is answered 404. Another service provider reuses the lowest free number. The client deletes User 17, a new User is created and receives 17, and a delayed `PATCH /Users/17` meant for the first person succeeds with 200 on the second.

## How ProtocolSoup tests it

`CreateUser` and `CreateGroup` in `storage.go` issue a random UUID once. `UpdateUser` and `UpdateGroup` set the `id` of the stored resource back to the one in the request path, so a body cannot change it. `handleReplaceUser` in `handlers.go` looks the resource up by that path before it replaces anything. No identifier is drawn from a counter or a pool, so a deleted `id` is not issued again.

`TestResourceIdentifiers` replaces a User with PUT, changes its `title` with PATCH, and retrieves it with `attributes=title`. All three responses carry the `id` issued at creation. `TestReplacingAUserKeepsItsIdentityAndCreationTime` sends a PUT whose body has `"id":"another-id"` and asserts 200 with the original `id`, the original `meta.created` and version `W/"2"`. `TestDeletedResourceIsGone` deletes a User and asserts 204, then 404 for GET, PUT, PATCH and DELETE at the old location. It creates a User from the same body, `userName` included, and asserts 201 with an `id` that is not the deleted one.

The captured passing exchange is `id-survives-replacement`. The conformance client, with an access token for the seeded SCIM client, replaces a User it created with PUT, and then retrieves it. Both responses carry the `id` the service provider issued when the User was created. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
