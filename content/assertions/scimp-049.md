---
id: scimp-049
name: A PATCH body carries one or more Operations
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
  The body of an HTTP PATCH request MUST contain the attribute "Operations",
  whose value is an array of one or more PATCH operations.
summary: A SCIM PATCH body has an Operations attribute whose array holds at least one operation. A missing or empty array is an error.
aliases:
  - Operations array
  - empty Operations
  - PATCH with no operations
  - invalidSyntax
---
## What this requires

RFC 7644 Section 3.5.2: "The body of an HTTP PATCH request MUST contain the attribute "Operations", whose value is an array of one or more PATCH operations."

There are two conditions. The attribute has to be there, and its array has to have at least one member. A single operation is still sent inside an array. What the service provider does with the members follows in the same section: "Operations are applied sequentially in the order they appear in the array." A request that breaks the rule fails as a whole, and "If a request fails, the server SHALL return an HTTP response status code and a JSON detail error response as defined in Section 3.12." Table 8 describes 400 as a request that "is unparsable, syntactically incorrect, or violates schema."

## Why it exists

A PATCH request with no operations asks for nothing. If the service provider answered it with 200, a client whose code failed to build its operations, or put them under another name, would be told that its change was made. The array form matters as well. It gives the operations an order, and later operations work on the result of earlier ones, so a service provider has to know that it has read all of them and in which sequence.

## What non-compliance looks like

A client computes the difference between its directory and the service provider, a fault leaves the list empty, and it sends `"Operations": []`. The service provider answers 200 with the unchanged User. The client marks the User as synchronised and does not look at it again. In another case a client sends its operation as an object in place of an array, or names the attribute `changes`, and gets 200 from a service provider that ignores what it does not recognise.

## How ProtocolSoup tests it

`parsePatchRequest` in `patch.go` decodes the body and refuses it when `Operations` has no members, whether the attribute is absent or its array is empty. The error is 400 with the `scimType` `invalidSyntax`, and the resource is not touched.

`TestPatchRequestMustBeWellFormed` sends thirteen PATCH bodies to a User and asserts 400 and a `scimType` for each. Two of them are about this rule: a body with the PatchOp URI and no `Operations`, and one with an empty `Operations` array. Both have to be answered 400 `invalidSyntax`.

The captured passing exchange is `patch-with-one-operation`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created whose `Operations` array holds one operation, and the service provider answers 200. The captured failing exchange is `patch-with-no-operations`. The client sends a PATCH to a User it created whose `Operations` array is empty, and the service provider answers 400. In both, the token request and the requests that create and delete the User are not recorded.
