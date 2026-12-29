---
id: scimp-013
name: meta.resourceType is set from the endpoint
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
    sections: ["3.3.1"]
assertion_text: >-
  When adding a resource to a specific endpoint, the meta attribute
  "resourceType" SHALL be set by the HTTP service provider to the
  corresponding resource type for the endpoint.
summary: The service provider sets meta.resourceType on a new resource from the endpoint it was posted to, whatever the client sent.
aliases:
  - meta.resourceType
  - resource type of an endpoint
  - POST /Users resourceType User
  - POST /Groups resourceType Group
---
## What this requires

RFC 7644 Section 3.3.1: "When adding a resource to a specific endpoint, the meta attribute "resourceType" SHALL be set by the HTTP service provider to the corresponding resource type for the endpoint."

The section gives the two cases every service provider meets: "For example, a POST to the endpoint "/Users" will set "resourceType" to "User", and "/Groups" will set "resourceType" to "Group"." The value comes from the endpoint and not from the request body. A client does not have to send it, and a client that sends another value does not change it, because `meta` and its sub-attributes are `readOnly`.

## Why it exists

A client can get resources of several types in one answer. A query to the Base URI returns Users and Groups in one list, and `meta.resourceType` is what says which is which. Section 3.4.2.1 builds on it: "A filter expression using "meta.resourceType" MAY be used to restrict results to one or more specific resource types (to exclude others)." That works only if the value is always there and always right. If clients supplied it, a User could be stored as a Group, and every later filter by type would put it on the wrong side.

## What non-compliance looks like

A service provider stores the `meta` it was sent. A client posts to `/Users` a body with `"meta":{"resourceType":"Group"}`, left over from a template. A query to the Base URI with the filter `meta.resourceType eq "User"` now misses that User, and an audit built on the query does not see the account. Another service provider leaves `resourceType` out altogether, so a client that reads a mixed list has to guess the type from which attributes are present.

## How ProtocolSoup tests it

The handler of each endpoint calls its own store function: `handleCreateUser` in `handlers.go` calls `CreateUser` in `storage.go`, and `handleCreateGroup` calls `CreateGroup`. Each builds a new `meta`, with a `resourceType` of `User` or `Group`, and replaces whatever the request carried.

`TestCreatedUserIsDescribedByItsHeaders` posts a User with no `meta` to `/scim/v2/Users` and asserts a `meta.resourceType` of `User` in the 201 response. `TestClientCannotSetReadOnlyAttributes` posts to the same endpoint a body whose `meta.resourceType` is `Group`. It asserts 201 and a `meta.resourceType` of `User`. `TestGroupNeedsADisplayName` covers the other endpoint: after three Groups refused for want of a `displayName`, it posts one that has it to `/scim/v2/Groups` and asserts 201 and a `meta.resourceType` of `Group`.

The captured passing exchange is `resource-type-from-the-endpoint`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with a POST to `/Users` and a Group with a POST to `/Groups`. The `meta.resourceType` of the first is `User` and of the second `Group`. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
