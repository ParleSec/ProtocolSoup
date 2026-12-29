---
id: scimp-067
name: Removing a required or read-only attribute is a mutability error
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
  If an attribute is removed or becomes unassigned and is defined as a
  required attribute or a read-only attribute, the server SHALL return an HTTP
  response status code and a JSON detail error response as defined in Section
  3.12, with a "scimType" error code of "mutability".
summary: A PATCH that removes a required or read-only attribute is refused with a SCIM error whose scimType is mutability.
aliases:
  - mutability
  - remove userName
  - required attribute removed
  - PATCH read-only attribute
---
## What this requires

RFC 7644 Section 3.5.2.2 closes its list of `remove` targets with a limit: "If an attribute is removed or becomes unassigned and is defined as a required attribute or a read-only attribute, the server SHALL return an HTTP response status code and a JSON detail error response as defined in Section 3.12, with a "scimType" error code of "mutability"."

The sentence names no status code. Section 3.12 introduces Table 9, where `mutability` is defined, with "For HTTP status code 400 (Bad Request) responses, the following detail error types are defined:", so the answer is 400. The rule covers a path that names the attribute, such as `userName`, and a removal that leaves the attribute with no value. It applies to a read-only attribute, such as `id` or a User's `groups`, whether or not it is required.

## Why it exists

A User without a `userName`, or a Group without a `displayName`, no longer conforms to its own schema, and other clients that look the resource up by that attribute stop finding it. A read-only attribute belongs to the service provider, so a client's request to remove it cannot be honoured. The keyword tells the client why. With a bare 400 it could not tell a forbidden change from a mistyped path.

## What non-compliance looks like

A client sends a PATCH with `op` `remove` and `path` `userName`. A service provider that applies it answers 200 and stores a User nobody can find by name. One that ignores the operation answers 200 or 204 with the `userName` still there, and the client's record of the User is wrong. One that answers 400 with `invalidPath` sends the developer to look for a syntax fault in a path that is correct.

## How ProtocolSoup tests it

`removeAttribute` in `patch.go` returns `errRequired`, a 400 with the `scimType` `mutability`, when the attribute is required and is named by the path or would lose its last value. Before that, `target` answers a path to a read-only attribute with `ErrMutability` from `errors.go`, which has the same status and keyword.

`TestPatchRespectsMutability` sends nine PATCH requests and asserts 400 `mutability` for each. Two remove a required attribute: the `userName` of a User and the `displayName` of a Group. Two remove a read-only one: the `groups` and the `id` of a User. The other five try to change what a client may not: a User's `id`, by path and in a value with no path, `meta.created`, a User's `groups`, and the `value` of a Group member. `TestUserNameIsNotEmpty` sends five requests that would leave a User without a `userName`, one of them a PATCH that removes it. It asserts 400 for each, with the `scimType` `mutability` for the removal and `invalidValue` for the other four, and that the stored `userName` is unchanged.

The captured failing exchange is `required-attribute-removed`. The conformance client sends a PATCH to a User it created that removes `userName`, a required attribute, and the service provider answers 400 with the `scimType` `mutability`. The token request and the requests that create and delete the User are not recorded. There is no captured passing exchange: the requirement constrains the answer to a request the service provider refuses, so every exchange that shows it is a refusal.
