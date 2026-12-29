---
id: scims-014
name: A representation carries a non-empty schemas array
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
    sections: ["3"]
assertion_text: >-
  All representations of SCIM schemas MUST include a non-empty array with
  value(s) of the URIs supported by that representation.
summary: The schemas array of a SCIM representation holds at least one URI, so an empty array is refused like a missing one.
aliases:
  - empty schemas array
  - non-empty schemas
  - schemas is required
  - invalidValue
---
## What this requires

RFC 7643 Section 3: "All representations of SCIM schemas MUST include a non-empty array with value(s) of the URIs supported by that representation."

Presence alone does not satisfy the rule. The array needs at least one URI, and Section 3.3 says which one that is for a resource: "The "schemas" attribute MUST contain at least one value, which SHALL be the base schema for the resource." A User's array therefore always holds `urn:ietf:params:scim:schemas:core:2.0:User`, and the URIs of extensions are added to it.

An empty array also counts as no value at all. Section 2.5 treats an empty array and an unassigned attribute as equivalent in state, so `"schemas":[]` leaves a required attribute without a value. RFC 7644 Section 3.12 gives `invalidValue` for that case.

## Why it exists

An empty array satisfies a check that only looks for the member, and still tells the receiver nothing. The reader cannot say which definitions apply to the attributes, which is the purpose of `schemas`. Empty arrays are easy to produce by accident: a client builds the list from the extensions a User has, finds none, and forgets the core schema. The rule makes that a detectable error at the point where it is made.

## What non-compliance looks like

A client sends `"schemas":[]` with a `userName`. A service provider that tests only for the presence of the member answers 201 and stores the empty list. Every later GET returns a User with an empty `schemas`. A client that looks for the core User URI before it processes a resource skips this User, and the person is missing from the target system without an error on either side.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` tests the length of the array first, and refuses a length of zero with 400 `invalidValue`. An absent attribute and an empty array take the same branch.

Two Go tests cover the row. `TestSchemasAttributeIsChecked` posts a User and a Group whose `schemas` is an empty array, and a User and a Group with no `schemas`, and asserts 400 `invalidValue` for all four. The test also asserts that a User created with two schemas is returned with two. `TestCreatedUserIsDescribedByItsHeaders` creates a User that names the core schema, asserts 201, and then retrieves it at its `meta.location`. It asserts that the body of the GET is identical to the body the creation returned, but does not look at `schemas` by name.

The captured passing exchange is `schemas-is-not-empty`. The conformance client creates a User with POST. The `schemas` array of the User the service provider returns holds one URI. The captured failing exchange is `empty-schemas-array`. The conformance client sends a POST to `/Users` whose `schemas` attribute is an empty array. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
