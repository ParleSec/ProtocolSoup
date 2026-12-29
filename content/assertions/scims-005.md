---
id: scims-005
name: A GET of a reference URI returns the target or a status code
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
    sections: ["2.3.7"]
assertion_text: >-
  A reference URI MUST be to an HTTP-addressable resource. An HTTP client
  performing a GET operation on a reference URI MUST receive the target
  resource or an appropriate HTTP response code.
summary: A client that sends a GET to a SCIM reference URI, such as a Group member's $ref, receives the target resource or a fitting HTTP status code.
aliases:
  - $ref
  - dereference a SCIM reference
  - Group member $ref
  - groups.$ref
  - HTTP-addressable resource
---
## What this requires

RFC 7643 Section 2.3.7: "A reference URI MUST be to an HTTP-addressable resource. An HTTP client performing a GET operation on a reference URI MUST receive the target resource or an appropriate HTTP response code."

A service provider that issues a reference, such as the `$ref` of a Group member, has to issue a URI at which it answers. A GET there returns the resource, or a status code that says why it does not, such as 404 for a resource that is gone or 401 for a request with no authorization. The rule does not oblige the service provider to keep every reference valid: "A SCIM service provider MAY choose to enforce referential integrity for reference types referring to SCIM resources." The status code is what tells the client that a target no longer exists.

## Why it exists

SCIM expresses relationships by reference. A Group lists its members by `value` and `$ref`, and a User lists its groups the same way. A client that wants the member's attributes follows the `$ref`. If the URI is not addressable, the client has to rebuild it from the `value`, the resource type and its own idea of the base URI. If a GET of it returns something other than the target or a status code, the client cannot tell a deleted member from a fault in the service provider.

## What non-compliance looks like

A service provider behind a gateway writes its internal host name into `$ref`. The client's GET fails to connect, with no HTTP response at all. Another service provider leaves the version segment out of the URI, and the request reaches a web page that answers 200 with HTML. The client expects a User, fails to parse the body, and may take the member to be missing and remove it on its own side.

## How ProtocolSoup tests it

`describeGroup` in `handlers.go` gives each member a `$ref` made of the service provider's base URI, `/scim/v2/Users/` and the member's id. `describeUser` does the same for each `groups` value with `/scim/v2/Groups/`. `handleGetUser` and `handleGetGroup` answer at those URIs, with 200 and the resource, or with 404 for an id the store does not hold. The tests cover the references this service provider issues, which are these two.

`TestUserGroupsNameTheGroupAndChangeThroughIt` reads a User who belongs to one Group. It asserts that the `$ref` of the `groups` value is the Group's URI, then retrieves the Group at that path and asserts that its `id` equals the membership's `value`. `TestGroupMembership` asserts on each read of a Group that every member's `$ref` is the URI of the User its `value` names. It also retrieves the User it added, at that path, and finds the Group among the User's `groups`.

The captured passing exchange is `reference-leads-to-its-target`. The conformance client retrieves a Group that has a User as its member, and then sends a GET to the `$ref` of that member. The service provider answers 200 with the User. The token request and the requests that create and delete the resources are not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
