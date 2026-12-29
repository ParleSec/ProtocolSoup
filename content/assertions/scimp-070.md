---
id: scimp-070
name: A replace of a complex attribute keeps the other sub-attributes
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
    sections: ["3.5.2.3"]
assertion_text: >-
  If the target location specifies a complex attribute, a set of
  sub-attributes SHALL be specified in the "value" parameter, which replaces
  any existing values or adds where an attribute did not previously exist.
  Sub-attributes that are not specified in the "value" parameter are left
  unchanged.
summary: A PATCH replace of a complex attribute changes the sub-attributes its value gives and leaves the others unchanged.
aliases:
  - replace name keeps familyName
  - PATCH complex attribute
  - sub-attributes left unchanged
  - name.givenName
---
## What this requires

RFC 7644 Section 3.5.2.3: "If the target location specifies a complex attribute, a set of sub-attributes SHALL be specified in the "value" parameter, which replaces any existing values or adds where an attribute did not previously exist. Sub-attributes that are not specified in the "value" parameter are left unchanged."

A `replace` whose path is `name` is a merge. The client sends a JSON object with the sub-attributes it wants to set, and the service provider writes those and keeps the rest. A client that wants a sub-attribute gone has to remove it, for example with the path `name.middleName`. The value has to be a set of sub-attributes, so a string for `name` does not fit the attribute's type, and Table 9 has `invalidValue` for that.

## Why it exists

The word `replace` suggests that the old value goes and the new one takes its place, and for a single-valued attribute it does. For a complex attribute the two readings give different results from the same request. The rule picks the merge, so a client can send a new `givenName` without first reading the `familyName` it is not changing, and two clients that manage different sub-attributes do not erase each other's values.

## What non-compliance looks like

A User has a `givenName` and a `familyName`. A client sends a `replace` with the path `name` and a value with a new `givenName` only. A service provider that swaps the object returns a User with no `familyName`. The response is a 200, so nothing tells the client that it has lost data, and the missing surname spreads to every system that reads the User afterwards.

## How ProtocolSoup tests it

`setAttribute` in `patch.go` takes the current object of a complex attribute, or an empty one if there is none, and writes each sub-attribute of the value into it. The others are not touched. `checkValue` runs first and answers 400 `invalidValue` when the value is not a JSON object or names a sub-attribute the schema does not have.

`TestPatchOperations` adds `name.middleName` to a User who has a `givenName` and a `familyName`, and then sends a `replace` of `name` with a new `givenName` only. It asserts that the returned `name` has the new `givenName` and the same `familyName` and `middleName`. `TestPatchRequestMustBeWellFormed` sends the string `Zed Alpha` as the value for `name`, once with `add` and once with `replace`, and asserts 400 `invalidValue` for both. `TestPatchOfAComplexAttributeTakesSubAttributes` adds a `middleName` to `name` with an object, then replaces `name` with an object that has a new `givenName` and an `honorificPrefix`. It retrieves the User and asserts that both are set and that the `familyName` and `middleName` are as they were.

The captured passing exchange is `other-sub-attributes-kept`. The conformance client created a User with a `givenName` and a `familyName`. It sends a PATCH that replaces `name` with a value that gives a `givenName` only, and the User the service provider returns has the new `givenName` and the `familyName` it had. The captured failing exchange is `complex-attribute-replaced-with-a-string`. The client sends a PATCH to a User it created that replaces `name` with a string and no set of sub-attributes, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request and the requests that create and delete the User are not recorded.
