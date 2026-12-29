---
id: scimp-063
name: Removing a single-valued attribute leaves it unassigned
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
  If the target location is a single-value attribute, the attribute and its
  associated value is removed, and the attribute SHALL be considered
  unassigned.
summary: A PATCH remove whose path is a single-valued attribute deletes the attribute and its value, and the attribute is then unassigned.
aliases:
  - PATCH remove
  - unassigned attribute
  - remove title from a User
  - clear a SCIM attribute
---
## What this requires

RFC 7644 Section 3.5.2.2: "If the target location is a single-value attribute, the attribute and its associated value is removed, and the attribute SHALL be considered unassigned."

The client names the attribute in `path` and sends no `value`. The service provider takes the attribute off the resource. RFC 7643 Section 2.5 says what unassigned means: "Unassigned attributes, the null value, or an empty array (in the case of a multi-valued attribute) SHALL be considered to be equivalent in "state"." It also says that in JSON "unassigned attributes, although they are defined in schema, MAY be omitted for compactness." The state has to hold everywhere the attribute is read, so a `pr` filter no longer selects the resource by that attribute. An attribute the schema requires is not removable this way; the same section gives that case the `scimType` `mutability`.

## Why it exists

A client needs a way to say that a User no longer has a title, as distinct from saying that the title is some other value. Without a defined result, one service provider would delete the attribute, another would keep it with an empty string, and a third would ignore the operation because it carries no `value`. The client could not tell from the response whether the old value was gone, and a filter that tests for presence would give different answers at each.

## What non-compliance looks like

A client sends a PATCH with `op` `remove` and `path` `title`. The service provider answers 200 and returns the User with `title` set to an empty string, or with the title it had. In the first case a filter of `title pr` may still select the User, depending on how the empty string is stored. In the second the client takes the 200 as success and records the title as removed, while other clients go on reading the old one.

## How ProtocolSoup tests it

`removeAttribute` in `patch.go` resolves the path against the schema and, when the path has no value filter and no sub-attribute, deletes the attribute from the resource. It refuses a required attribute first. The response is built from the stored result, so a removed attribute is absent from it.

`TestPatchRemove` removes `title` from a User whose title is `Engineer`. It asserts 200, that the returned User has no `title`, and that a query for the User with `title pr` in its filter no longer returns it. `TestPatchOperations` applies a series of changes to one User, removes `title` near the end, and asserts that the returned User has none.

The captured passing exchange is `single-valued-attribute-removed`. The conformance client sends a PATCH to a User it created that removes the `title`, a single-valued attribute. The User the service provider returns has no title. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
