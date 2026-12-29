---
id: scimp-060
name: An add to a complex attribute gives its sub-attributes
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
    sections: ["3.5.2.1"]
assertion_text: >-
  If the target location specifies a complex attribute, a set of
  sub-attributes SHALL be specified in the "value" parameter.
summary: An add operation whose path is a complex attribute, such as name, carries a JSON object of sub-attributes as its value.
aliases:
  - PATCH name
  - complex attribute
  - sub-attributes
  - name.givenName
  - invalidValue
---
## What this requires

RFC 7644 Section 3.5.2.1, on the target of an `add`: "If the target location specifies a complex attribute, a set of sub-attributes SHALL be specified in the "value" parameter."

With the path `name`, the `value` is an object such as `{"givenName": "Barbara", "familyName": "Jensen"}`. A bare string is not a set of sub-attributes. A client that wants to set just one can also put it in the path, `name.givenName`, and then the `value` is a string, because the target is no longer the complex attribute. For the `replace` operation, Section 3.5.2.3 has the same rule and says what happens to the rest: "Sub-attributes that are not specified in the "value" parameter are left unchanged." A value of the wrong type gets status 400, and Table 9 has the keyword `invalidValue` for a value "not compatible with the operation or attribute type".

## Why it exists

A complex attribute has no value of its own, only its sub-attributes. If a client could send a string for `name`, the service provider would have to decide what it is: the `formatted` name, or a given name and a family name to be split at a space. Two service providers would decide differently. An object with named sub-attributes leaves nothing to guess.

## What non-compliance looks like

A client sends an `add` with the path `name` and the value `Barbara Jensen`. One service provider answers 200 and stores the string as `formatted`, another splits it at the space, and a third stores the string where an object belongs. In the third case the next GET returns a `name` that is not an object, and clients that read `name.familyName` fail on it.

## How ProtocolSoup tests it

`checkValue` in `patch.go` compares the value of an operation with the attribute's definition. For a complex attribute it requires a JSON object whose members are all sub-attributes the schema defines, and returns 400 `invalidValue` otherwise. `setAttribute` then writes the sub-attributes given and leaves the others as they were, for `add` and for `replace` alike.

`TestPatchRequestMustBeWellFormed` sends eighteen PATCH bodies to a User and asserts 400 and a `scimType` for each. One of them is an `add` with the path `name` and a string, which has to get `invalidValue`, and another is a `replace` with the same path and string, which has to get the same. `TestPatchOperations` has two requests on `name`. An `add` with the path `name.middleName` sets that sub-attribute and keeps `givenName` and `familyName`. A `replace` with the path `name` and an object that has only `givenName` changes it and keeps the other two. `TestPatchOfAComplexAttributeTakesSubAttributes` sends an `add` with the path `name` and an object that has only `middleName`. It asserts 200, retrieves the User and asserts that `name` has the new `middleName` beside the `givenName` and `familyName` it had. It then does the same for a `replace` that gives a `givenName` and an `honorificPrefix`.

The captured passing exchange is `sub-attributes-for-a-complex-attribute`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created with an `add` operation whose path is `name` and whose value is a JSON object of sub-attributes, and the service provider answers 200 with a User that has them. The captured failing exchange is `string-for-a-complex-attribute`. The client sends an `add` operation whose path is `name` and whose value is a string, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request and the requests that create and delete the User are not recorded.
