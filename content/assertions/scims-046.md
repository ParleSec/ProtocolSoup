---
id: scims-046
name: A Group has a displayName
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["4.2"]
assertion_text: >-
  displayName A human-readable name for the Group. REQUIRED.
summary: Every Group has a displayName, so a service provider refuses to create or replace a Group without one.
aliases:
  - Group displayName
  - displayName required
  - create group without name
  - invalidValue
---
## What this requires

RFC 7643 Section 4.2 defines the one singular attribute the Group schema adds: "displayName A human-readable name for the Group. REQUIRED."

A client has to send a `displayName` when it creates a Group. It has to send it again when it replaces one, because RFC 7644 Section 3.5.1 says "If an attribute is "required", clients MUST specify the attribute in the PUT request." A service provider refuses a request that leaves it out with 400 and the `scimType` `invalidValue`, which Table 9 of RFC 7644 defines to cover a required value that is missing. An empty string or a JSON `null` gives the Group no name either. A PATCH that would remove the attribute from an existing Group is a different error, `mutability`. The other attribute of the schema, `members`, is not marked as required, so a Group with a name and no members is valid.

## Why it exists

A Group carries an `id`, which is opaque, and a list of members. Neither tells an administrator what the Group is for. The name is what a person sees when assigning a User or reviewing access, and it is what provisioning clients commonly use to match a Group in the source directory with one at the service provider. A Group without a name cannot be found that way. The client looks for it, does not find it and creates another.

## What non-compliance looks like

A client sends a POST to `/Groups` with `schemas` and `members` and no `displayName`, and the service provider answers 201. The new Group appears as a blank line in an administrator's list, and a filter such as `displayName eq "Tour Guides"` never returns it. A client that retries after noticing the gap leaves a second nameless Group behind. With PUT the damage is to an existing Group: a request that omits the attribute wipes the name of a Group that already grants access.

## How ProtocolSoup tests it

`checkGroup` in `handlers.go` refuses a Group whose `displayName` is absent, `null` or empty with 400 `invalidValue`. `handleCreateGroup`, `handleReplaceGroup` and `handlePatchGroup` all call it. `getGroupSchema` in `discovery.go` publishes the attribute with `required` set to `true`, and `removeAttribute` in `patch.go` refuses to remove a required attribute with `mutability`.

`TestGroupNeedsADisplayName` sends three Groups to `/scim/v2/Groups`: one with no `displayName`, one with an empty string and one with `null`. It asserts 400 `invalidValue` for each. A Group named `Tour Guides` is answered 201 with that name and a `meta.resourceType` of `Group`. `TestGroupMembership`, which is mostly about members, ends with a PUT of an existing Group whose body has only `schemas`, and asserts 400.

The captured passing exchange is `group-with-a-display-name`. The conformance client creates a Group with POST whose body has a `displayName`. The service provider answers 201 and returns it. The captured failing exchange is `group-without-a-display-name`. The client sends a POST to `/Groups` with no `displayName`, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request is not recorded and the access token is revoked afterwards.
