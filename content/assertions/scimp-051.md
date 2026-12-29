---
id: scimp-051
name: A remove operation needs a path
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
  - rfc: RFC 7644
    sections: ["3.5.2"]
assertion_text: >-
  The "path" attribute is OPTIONAL for "add" and "replace" and is REQUIRED for
  "remove" operations.
summary: In a SCIM PATCH, path is optional for add and replace. A remove operation without one fails with 400 noTarget.
aliases:
  - noTarget
  - remove without path
  - PATCH path optional
  - remove an attribute
---
## What this requires

RFC 7644 Section 3.5.2: "The "path" attribute is OPTIONAL for "add" and "replace" and is REQUIRED for "remove" operations."

An `add` or `replace` with no `path` works on the resource itself, and its `value` is an object of attributes to set. A `remove` carries no such list, so it has to say what to remove. Section 3.5.2.2 gives the consequence: "If "path" is unspecified, the operation fails with HTTP status code 400 and a "scimType" error code of "noTarget"." The `path` can name an attribute, a sub-attribute, or the values of a multi-valued attribute that a filter selects.

## Why it exists

For `add` and `replace` with no `path`, the attribute names in `value` say what changes. For `remove` there is nothing else in the operation to say it. The one literal reading of a `remove` with no `path` is that the target is the whole resource, and SCIM has DELETE for that. Requiring the `path` keeps a client's mistake in building one operation from being read as an instruction to wipe a User.

## What non-compliance looks like

A client wants to remove a member from a Group and sends `{"op": "remove", "value": [...]}` with the member in `value` and no `path`. A service provider that ignores the operation and answers 200 leaves the person in the Group, with the access that goes with it, while the client records the removal. A service provider that takes the resource as the target clears every attribute it can. The answer the RFC gives, 400 with `noTarget`, tells the client which part of its request to correct.

## How ProtocolSoup tests it

`applyPatchOperation` in `patch.go` handles an operation with no `path`. For `remove` it returns 400 with the `scimType` `noTarget`. For `add` and `replace` it takes the `value` as an object of attributes and sets each one. With a `path`, a `remove` goes to `removeAttribute`.

`TestPatchRequestMustBeWellFormed` sends eighteen PATCH bodies to a User and asserts 400 and a `scimType` for each. One is a `remove` with no `path`, which has to get `noTarget`. Two more are a `replace` with no `path`, one with a string as its `value` and one with an empty object, and both have to get `invalidValue`. `TestPatchOperations` has the accepted forms, each answered 200. A `replace` with no `path` sets `displayName` and `nickName`. A `remove` with the path `title` leaves the User without a title. Two more use a filter on `emails`: the first removes the one value of the type `other`, and the second removes every value left, after which the User has no `emails`.

The captured passing exchange is `remove-with-a-path`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created with a `remove` operation whose path is `title`, and the service provider answers 200 with a User that has no title. The captured failing exchange is `remove-without-a-path`. The client sends a `remove` operation that has no `path`, and the service provider answers 400 with the `scimType` `noTarget`. In both, the token request and the requests that create and delete the User are not recorded.
