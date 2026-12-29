---
id: scimp-061
name: Adding a value that is already there changes nothing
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.2.1"]
assertion_text: >-
  If the target location already contains the value specified, no changes
  SHOULD be made to the resource, and a success response SHOULD be returned.
summary: A PATCH that adds a value the resource already has should succeed and leave the resource, its version and its modification time as they were.
aliases:
  - add an existing member
  - idempotent PATCH add
  - duplicate member
  - meta.lastModified unchanged
---
## What this requires

RFC 7644 Section 3.5.2.1: "If the target location already contains the value specified, no changes SHOULD be made to the resource, and a success response SHOULD be returned."

There are two parts. The resource stays as it is: a multi-valued attribute does not get a second copy of the value. And the client is told that the request succeeded, not that there was a conflict. The next sentence has the timestamp follow: "Unless other operations change the resource, this operation SHALL NOT change the modify timestamp of the resource." The RFC repeats the rule in its example of adding a User to a Group: "If the user was already a member of this group, no changes should be made to the resource, and a success response should be returned."

## Why it exists

A provisioning client cannot always tell whether an earlier request arrived. After a timeout, the sensible step is to send the `add` again. This rule makes that safe, because the state the client asked for is the state it finds, and the answer says so. It also keeps `meta.version` and `meta.lastModified` meaningful. If a repeated `add` moved them, other clients that hold the old entity-tag would have their next `If-Match` request refused, and a synchronisation that selects by `meta.lastModified` would fetch resources in which nothing is different.

## What non-compliance looks like

A client adds a User to a Group, loses the response and repeats the request. One service provider answers 409, and the client raises an alarm about a membership that is as it should be. Another appends the member again. The Group then lists the User twice, and a later `remove` that takes out one entry leaves the person in the Group.

## How ProtocolSoup tests it

`setAttribute` in `patch.go` uses `indexOfValue` to find a value of a multi-valued attribute that is already there, and does not append it a second time. `handlePatchUser` in `handlers.go` compares the result with the stored User through `sameResource`, and `handlePatchGroup` compares the members, the `displayName` and the `externalId`. When nothing differs, neither writes to the store, and the answer is 200 with the resource as it was.

`TestPatchThatChangesNothingLeavesTheVersion` sends a User two PATCH requests, one that adds the title it has and one that adds a work email it has. It asserts 200 for both, and then that the whole of `meta` is the same as before. `TestGroupMembership` adds a User to a Group and then adds the same User again. It asserts 200, two members as before the repeat, and an unchanged `meta.version`.

The captured passing exchange is `value-already-there`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created a Group with a User as its member. It sends a PATCH that adds the same member. The service provider answers 200 with the Group, which has the member once and the version it had. The token request and the requests that create and delete the User and the Group are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
