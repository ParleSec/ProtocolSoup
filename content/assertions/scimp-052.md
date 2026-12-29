---
id: scimp-052
name: An operation the attribute does not allow is answered with an error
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
    sections: ["3.5.2"]
assertion_text: >-
  An operation that is not compatible with an attribute's mutability or schema
  SHALL return the appropriate HTTP response status code and a JSON detail
  error response as defined in Section 3.12.
summary: A PATCH operation that an attribute's mutability or schema does not allow is answered with an HTTP error status and a SCIM error body, not ignored.
aliases:
  - mutability
  - PATCH a readOnly attribute
  - invalidValue
  - remove a required attribute
  - immutable
---
## What this requires

RFC 7644 Section 3.5.2: "An operation that is not compatible with an attribute's mutability or schema SHALL return the appropriate HTTP response status code and a JSON detail error response as defined in Section 3.12."

The section gives an example of the first kind: "For example, a client MUST NOT modify an attribute that has mutability "readOnly" or "immutable"." It also gives the exception: "However, a client MAY "add" a value to an "immutable" attribute if the attribute had no previous value." The second kind covers a value of the wrong type or a sub-attribute the schema does not have. The status is 400 in these cases, and Table 9 has the keywords. `mutability` is for a modification that "is not compatible with the target attribute's mutability or current state", and `invalidValue` is for a value "not compatible with the operation or attribute type". Removing a required attribute is a `mutability` error too, under Section 3.5.2.2.

## Why it exists

On a PUT, a service provider ignores `readOnly` values, because a client may send the whole resource back. An operation in a PATCH is different: the client picked that attribute on purpose. Ignoring it would mean answering 200 to a change that was not made. The `scimType` lets a program tell an attribute that cannot be changed from a value that needs correcting.

## What non-compliance looks like

A client sends an `add` on a User's `groups` to put the person in a Group. The attribute is `readOnly`, so the service provider drops the operation and answers 200. The client reports the access as granted, and the Group has no new member. Or a client sends `active` as the string `yes`. A service provider that reads it as false has disabled the account.

## How ProtocolSoup tests it

`target` in `patch.go` resolves each path and returns the `mutability` error for a `readOnly` attribute or sub-attribute. `immutable` does so for an `immutable` one that already has another value, and `errRequired` for the removal of a required one. `checkValue` compares the value with the attribute's type and returns `invalidValue`. It drops a `readOnly` sub-attribute given inside the object for a complex attribute, without an error. `WriteError` in `errors.go` sends the response.

`TestPatchRespectsMutability` sends nine operations and asserts 400 `mutability` for each: remove `userName`, `groups` and `id` from a User; replace `id`, by path and inside a `value` with no path; replace `meta.created`; add `groups` to a User; remove a Group's `displayName`; and change the `value` of a member. `TestPatchRequestMustBeWellFormed` covers the schema side. It asserts 400 `invalidValue` for a string given to `active`, for an `emails` value with an unknown sub-attribute and for a string given to `name` by an `add` and by a `replace`, and 400 `invalidPath` for the path `shoeSize`.

There is no captured passing exchange, because the requirement is about the response to a request that is refused. There are two captured failing exchanges, each a PATCH to a User the conformance client created. In `operation-against-mutability`: the client replaces the `id`, a `readOnly` attribute, and the service provider answers 400 with the `scimType` `mutability`. In `operation-against-the-schema`: the client replaces `active`, a Boolean attribute, with a string, and the service provider answers 400 with the `scimType` `invalidValue`. The token request and the requests that create and delete the User are not recorded.
