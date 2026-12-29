---
id: scimp-065
name: A remove with a value filter removes the matching values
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.2.2"]
assertion_text: >-
  If the target location is a multi-valued attribute and a complex filter is
  specified comparing a "value", the values matched by the filter are removed.
  If no other values remain after removal of the selected values, the
  multi-valued attribute SHALL be considered unassigned.
summary: A PATCH remove with a filter on value removes the matching values, and a multi-valued attribute left with no values is unassigned.
aliases:
  - remove a group member
  - members value eq
  - PATCH remove with a filter
  - noTarget
---
## What this requires

RFC 7644 Section 3.5.2.2: "If the target location is a multi-valued attribute and a complex filter is specified comparing a "value", the values matched by the filter are removed. If no other values remain after removal of the selected values, the multi-valued attribute SHALL be considered unassigned."

The filter sits in square brackets after the attribute name, as in `members[value eq "2819c223-7f76-453a-919d-413861904646"]`. The service provider removes the values it selects and keeps the rest. When the last one goes, the attribute has no value at all, which RFC 7643 Section 2.5 treats as the same state as an empty array.

## Why it exists

This is how a client takes one User out of a Group without sending the other members. A client that had to replace the whole list would overwrite any membership another client had changed since it read the Group, and would have to send every member of a large Group to drop one. The second sentence fixes the end state: a Group whose last member was removed is in the same state as a Group that never had one, so `members pr` is false for both.

## What non-compliance looks like

A client sends a `remove` with the path `members[value eq "…"]` for one User. A service provider that ignores the filter removes every member, and Users the client never mentioned lose their access. One that does not understand the filter answers 200 and removes nothing, and the client records a deprovisioning that did not happen. One that leaves an empty placeholder value after the last removal returns a Group with a member that has no `value`.

## How ProtocolSoup tests it

`removeAttribute` in `patch.go` passes the filter to `matching`, which returns the values it selects, and keeps the others. When none are kept it deletes the attribute. A filter that selects nothing changes nothing, and the answer is 200. This follows the text before the member example in Section 3.5.2.2, on a User who is not a member: "If the user was not a member of this group, no changes should be made to the resource, and a success response should be returned." The `scimType` `noTarget` is kept for a `remove` with no path and for a `replace` whose filter matches nothing.

`TestPatchRemove` removes a User's home email, then removes the remaining one with `emails[value eq "alpha@work.example.com"]`. It asserts that the returned User has no `emails` and that a filter with `emails pr` no longer selects the User. It ends by removing from a Group, by `value`, a User who is not a member, and asserts 200 and that the whole Group, `meta` included, is the same as before. `TestGroupMembership` adds a second member to a Group, removes that member by `value`, and asserts 200 and that the first member is the only one left.

The captured passing exchange is `values-matched-by-value-removed`. The conformance client created a Group with a User as its only member. It sends a PATCH that removes the member whose `value` is the User's `id`. No value remains, and the Group the service provider returns has no `members` attribute. The token request and the requests that create and delete the resources are not recorded. There is no captured failing exchange: the registry reads the requirement as saying what the service provider does, with no request refused under it.
