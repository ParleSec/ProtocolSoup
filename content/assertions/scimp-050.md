---
id: scimp-050
name: Each PATCH operation has one op member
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
    sections: ["3.5.2"]
assertion_text: >-
  Each PATCH operation object MUST have exactly one "op" member, whose value
  indicates the operation to perform and MAY be one of "add", "remove", or
  "replace".
summary: Each operation in a SCIM PATCH request has one op member, and its value is add, remove or replace.
aliases:
  - op add remove replace
  - op move
  - JSON Patch copy and test
  - invalidSyntax
---
## What this requires

RFC 7644 Section 3.5.2: "Each PATCH operation object MUST have exactly one "op" member, whose value indicates the operation to perform and MAY be one of "add", "remove", or "replace"."

A client puts one `op` in every operation object and uses one of the three values, in lower case as the RFC writes them. SCIM defines no others. The section takes the general form from JSON Patch and names what it leaves out: "One difference between SCIM PATCH and JSON Patch is that SCIM servers do not support array indexing and do not support [RFC6902] operation types relating to array element manipulation, such as "move"." A service provider that gets an operation it cannot identify has nothing to apply, so the request fails.

## Why it exists

The same `path` and `value` mean different things under different values of `op`. With `members` as the path, `add` puts a User into a Group, while `replace` makes that User its only member. A service provider that guessed at a missing or unknown `op` could empty a Group by accident. The format also looks like JSON Patch, so a client built on a JSON Patch library may produce `move` or `copy` and needs to be told plainly that SCIM has no such operation.

## What non-compliance looks like

A client sends an operation with `op` set to `move`. The service provider skips it, applies the rest of the array and answers 200. The client counts all its operations as done. Or an operation arrives with no `op`, and the service provider treats it as `replace`: a client that meant to add one member to a Group has removed all the others.

## How ProtocolSoup tests it

`parsePatchRequest` in `patch.go` reads `op` from each operation object and compares it with the three values exactly, including case. Any other value, a value that is not a string, or no `op` at all gets 400 with the `scimType` `invalidSyntax`, before any operation is applied. A JSON decoder keeps the last of two members with the same name and does not report the other, so `patchOperationMembers` counts the members named `op` itself. An operation with more than one gets the same 400, and so does one that is not a JSON object.

`TestPatchRequestMustBeWellFormed` sends eighteen PATCH bodies to a User and asserts 400 and a `scimType` for each. Four of them are about this rule, and each has to get `invalidSyntax`: an operation whose `op` is `move`, one with no `op`, one with two `op` members, `add` and `replace`, and an operation that is a string instead of an object. The test then retrieves the User and asserts that its title and `meta.version` have not changed.

The captured passing exchange is `operation-with-a-defined-op`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created whose one operation has the `op` `replace`, and the service provider answers 200. There are two captured failing exchanges, each a PATCH to a User the client created. In `operation-with-an-undefined-op`: the operation has the `op` `move`, and the service provider answers 400 with the `scimType` `invalidSyntax`. In `operation-with-two-op-members`: the operation has two `op` members, `add` and `replace`, and the answer is the same. In all three, the token request and the requests that create and delete the User are not recorded.
