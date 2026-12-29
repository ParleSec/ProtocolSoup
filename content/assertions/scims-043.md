---
id: scims-043
name: Group membership changes through the Group resource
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
    sections: ["4.1.2"]
assertion_text: >-
  Since this attribute has a mutability of "readOnly", group membership
  changes MUST be applied via the "Group" Resource (Section 4.2).
summary: A client changes group membership by updating the Group's members; the groups attribute of a User is readOnly and a PATCH of it is refused.
aliases:
  - groups readOnly
  - mutability
  - add user to group
  - members PATCH
---
## What this requires

RFC 7643 Section 4.1.2 says of the `groups` attribute of a User: "Since this attribute has a mutability of "readOnly", group membership changes MUST be applied via the "Group" Resource (Section 4.2)."

A client that wants to add a User to a Group, or remove one, sends the change to the Group and names the User in `members`. The `groups` attribute of the User then shows the result. What happens to an attempt through the User depends on the method. For PATCH, RFC 7644 Section 3.5.2 says "a client MUST NOT modify an attribute that has mutability "readOnly" or "immutable"", and such an operation fails with 400 and the `scimType` `mutability`. For PUT, Section 3.5.1 says of a `readOnly` attribute "Any values provided SHALL be ignored." The request succeeds and the membership stays as it was.

## Why it exists

Membership can be read from two sides, and if both sides could be written they could disagree. A client that retrieves a User, changes its title and sends the whole User back with PUT would also send back the `groups` list it read earlier, and would undo any membership change made in between. Giving the Group sole ownership removes that conflict.

## What non-compliance looks like

A client sends a PATCH to `/Users/{id}` that adds a value to `groups`. A non-conforming service provider answers 200 and either ignores the operation or writes a list on the User that the Group does not share. In the first case the client records a grant that never happened. In the second, `GET /Users/{id}` and `GET /Groups/{id}` give different answers about who belongs to the Group. The dangerous case is a removal: the client believes access was withdrawn, and the Group still lists the User.

## How ProtocolSoup tests it

The User schema marks `groups` as `readOnly`, and `target` in `patch.go` refuses a PATCH operation on such an attribute with 400 `mutability` before anything is changed. For POST and PUT the store drops the `groups` a client sent. `describeUser` in `handlers.go` fills the attribute from the membership of the Groups each time a User is returned.

`TestUserGroupsNameTheGroupAndChangeThroughIt` sends a PATCH that removes `groups` from a User and asserts 400 `mutability`. It sends a PUT of the User with an empty `groups` array and asserts that the User still shows its one Group. It then removes the User from the Group's `members`, asserts 200, and asserts that `groups` is gone from the User. `TestPatchRespectsMutability` includes a PATCH that adds a value to `groups`, and asserts 400 `mutability`. `TestGroupMembership` adds a User to a Group with a PATCH of the Group, asserts 200, and asserts that the User shows the Group.

The captured passing exchange is `membership-through-the-group`. The conformance client adds a User to a Group with a PATCH of the Group, and then retrieves the User, whose `groups` attribute names the Group. The captured failing exchange is `membership-through-the-user`. The client sends a PATCH to a User it created that adds a value to `groups`, naming a Group it created. The service provider answers 400 with the `scimType` `mutability`. In both, the token request and the requests that create and delete the resources are not recorded, and the access token is revoked afterwards.
