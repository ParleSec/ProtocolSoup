---
id: scims-069
name: An immutable attribute is not updated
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
normative_level: SHALL NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  immutable The attribute MAY be defined at resource creation (e.g., POST) or
  at record replacement via a request (e.g., a PUT). The attribute SHALL NOT
  be updated.
summary: An immutable attribute can be given a value once, and a request that would change the value is refused with 400 mutability.
aliases:
  - immutable
  - mutability
  - members.value
  - replace group member
---
## What this requires

RFC 7643 Section 7 defines the keyword: "immutable The attribute MAY be defined at resource creation (e.g., POST) or at record replacement via a request (e.g., a PUT). The attribute SHALL NOT be updated."

An `immutable` attribute can be set, and once set it keeps its value. RFC 7644 fills in the methods. For PATCH, Section 3.5.2 forbids a client to modify it and adds: "However, a client MAY "add" a value to an "immutable" attribute if the attribute had no previous value." For PUT, Section 3.5.1 says "If one or more values are already set for the attribute, the input value(s) MUST match, or HTTP status code 400 SHOULD be returned with a "scimType" error code of "mutability"."

In the core schemas the rule applies to Group membership. Section 4.2 of RFC 7643 says of `members`: "While values MAY be added or removed, sub-attributes of members are "immutable"." A client changes a Group by adding and removing members, not by editing one member into another.

## Why it exists

The `value` of a member is what the entry is: the `id` of a User. An entry whose `value` changes is no longer the same membership, although it sits in the same place in the array. An update of that kind would remove one User's access and grant another's in a single write that looks like an edit. With the rule, the change has to be sent as a remove and an add.

## What non-compliance looks like

A client sends `PATCH /Groups/{id}` with a `replace` whose path is `members[value eq "A"].value` and whose value is the `id` of User B. The service provider answers 200. User A has lost the Group and User B has gained it, and an audit of add and remove operations shows neither.

## How ProtocolSoup tests it

`getGroupSchema` in `discovery.go` publishes `value`, `$ref` and `type` of `members` as `immutable`. `immutable` in `patch.go` refuses a new value for such an attribute when it already has a different one, with `ErrMutability`, which is 400 with the `scimType` `mutability`. An attribute with no value yet can be set, and writing the value it already has is no change.

`TestPatchRespectsMutability` works on a Group with one member. One of its seven PATCH requests replaces the `value` of that member, selected by a value filter, with the `id` of another User, and the test asserts 400 `mutability`. `TestPublishedCharacteristicsAreTheOnesApplied` reads the Group schema from `/Schemas` and asserts that the `mutability` of `members.value` is `immutable`, so the published characteristic and the behaviour agree.

The captured passing exchange is `immutable-value-set-once`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, adds a User to a Group it created with a PATCH that adds a member. The `value` of a member is immutable and had no value before, and the service provider answers 200 with the Group and its member. The captured failing exchange is `immutable-value-replaced`. The client sends a PATCH to a Group it created that replaces the `value` of the Group's member with the `id` of another User, and the service provider answers 400 with the `scimType` `mutability`. In both, the token request, the set-up and the clean-up are not recorded.
