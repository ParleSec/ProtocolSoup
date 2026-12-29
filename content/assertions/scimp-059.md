---
id: scimp-059
name: An add operation carries a value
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
  - rfc: RFC 7644
    sections: ["3.5.2.1"]
assertion_text: >-
  The operation MUST contain a "value" member whose content specifies the
  value to be added.
summary: An add operation in a SCIM PATCH has a value member with what is to be added. Without one the operation is refused.
aliases:
  - add without value
  - value member
  - PATCH add
  - invalidValue
---
## What this requires

RFC 7644 Section 3.5.2.1, on the `add` operation: "The operation MUST contain a "value" member whose content specifies the value to be added."

The next sentence says what it can be: "The value MAY be a quoted value, or it may be a JSON object containing the sub-attributes of the complex attribute specified in the operation's "path"." When the operation has no `path`, the `value` holds the attributes themselves: "The "value" parameter contains a set of attributes to be added to the resource." The section names no error keyword for an `add` with no `value`. Table 9 has one that fits, `invalidValue`, which begins "A required value was missing". The status code is 400.

## Why it exists

An `add` with no `value` says where and not what. A service provider that tried to carry it out would have to invent the content: a null, an empty string, or nothing. Each reading changes the resource in a different way. Section 3.5.2.1 also has an `add` on a single-valued attribute replace the value that is there, so treating a missing `value` as empty would turn an `add` into a removal. SCIM has a separate `remove` for that.

## What non-compliance looks like

A client builds its operations from a directory record in which the title is not set, and its serialiser leaves out members that are null. It sends `{"op": "add", "path": "title"}`. One service provider answers 200 and does nothing, and the client thinks the title is stored. Another takes the missing `value` as null and clears a title that some other source had set. In neither case does the client learn that its request was incomplete.

## How ProtocolSoup tests it

`parsePatchRequest` in `patch.go` records whether each operation has a `value` member. `applyPatchOperation` refuses an `add` or a `replace` that has none, with 400 and the `scimType` `invalidValue`, before it looks at the `path`. The resource stays as it was.

`TestPatchRequestMustBeWellFormed` sends thirteen PATCH bodies to a User and asserts 400 and a `scimType` for each. One of them is an `add` with the path `title` and no `value`, which has to get `invalidValue`.

The captured passing exchange is `add-with-a-value`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created with an `add` operation whose value is a title, and the service provider answers 200 with a User that has the title. The captured failing exchange is `add-without-a-value`. The client sends a PATCH to a User it created with an `add` operation that has a `path` and no `value`, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request and the requests that create and delete the User are not recorded.
