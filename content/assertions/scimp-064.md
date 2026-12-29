---
id: scimp-064
name: Removing a multi-valued attribute removes all its values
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
  If the target location is a multi-valued attribute and no filter is
  specified, the attribute and all values are removed, and the attribute SHALL
  be considered unassigned.
summary: A PATCH remove whose path is a multi-valued attribute with no filter deletes every value, and the attribute is then unassigned.
aliases:
  - remove all emails
  - remove all members of a group
  - PATCH remove without a filter
  - multi-valued attribute unassigned
---
## What this requires

RFC 7644 Section 3.5.2.2: "If the target location is a multi-valued attribute and no filter is specified, the attribute and all values are removed, and the attribute SHALL be considered unassigned."

A `path` of `emails` or `members`, with nothing in square brackets, names the attribute as a whole. The service provider removes every value it holds and leaves the attribute with no value. RFC 7643 Section 2.5 puts an empty array and an absent attribute in the same state: "Unassigned attributes, the null value, or an empty array (in the case of a multi-valued attribute) SHALL be considered to be equivalent in "state"." RFC 7644 shows the operation in an example that removes all members of a Group with `"op":"remove","path":"members"`.

## Why it exists

SCIM PATCH has no array indexes, so a client cannot remove values by position. To empty an attribute it would otherwise have to read the resource, build a filter for each value and send one operation per value, and a value added by another client in the meantime would survive. A path with no filter gives it one operation with one meaning. The rule also settles that the operation takes everything, so a service provider does not treat a missing filter as an error or remove only the primary value.

## What non-compliance looks like

A client removes `emails` from a User who has two. The service provider answers 200 and returns the User with one email left, because it removed the first value only. The client believes that the addresses are gone, and mail or a password reset still goes to the one that stayed. On a Group the same fault with `members` leaves Users with access the client meant to withdraw. A service provider that refuses the request for lack of a filter forces the client to enumerate the values itself.

## How ProtocolSoup tests it

`removeAttribute` in `patch.go` takes a path with no filter and no sub-attribute as the attribute as a whole and deletes it from the resource, whatever number of values it has. An attribute the schema requires is refused with the `scimType` `mutability` before that.

`TestPatchRemove` adds two phone numbers to a User, one of type `work` and one of type `mobile`, and then sends a `remove` operation whose path is `phoneNumbers`. It asserts 200, that the returned User has no `phoneNumbers`, and that a query for the User with `phoneNumbers pr` in its filter no longer returns it.

The captured passing exchange is `multi-valued-attribute-removed`. The conformance client created a User with two emails. It sends a PATCH that removes `emails`, with no filter, and the User the service provider returns has no `emails` attribute. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
