---
id: scimp-044
name: HTTP PATCH is supported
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5"]
assertion_text: >-
  Resources such as Groups may be very large; hence, implementers SHOULD
  support HTTP PATCH [RFC5789] to enable partial resource modifications.
summary: A SCIM service provider should support HTTP PATCH, so a client can change part of a resource such as a large Group without sending all of it.
aliases:
  - SCIM PATCH
  - partial update
  - patch.supported
  - add a member to a large Group
---
## What this requires

RFC 7644 Section 3.5: "Resources such as Groups may be very large; hence, implementers SHOULD support HTTP PATCH [RFC5789] to enable partial resource modifications."

PATCH is recommended, not required. Section 3.5.2 describes it as "an OPTIONAL server function that enables clients to update one or more attributes of a SCIM resource using a sequence of operations to "add", "remove", or "replace" values." A service provider that supports it implements those three operations. Either way it says so in its configuration: "Service provider support for HTTP PATCH may be discovered by querying the service provider configuration (see Section 4)." The attribute is `patch.supported` of `ServiceProviderConfig`. For a service provider that does not support PATCH, Table 8 gives the status code 501.

## Why it exists

The statement carries its own reason: a Group may be very large. With PUT alone, adding one member means retrieving the whole Group, adding a value to `members` and sending every member back. That costs a transfer of the full list for each change. It also widens the window for lost updates: two clients that each retrieve the Group, add a different member and PUT the result leave only the second one's member in place, unless both use `If-Match`. A PATCH names the one member to add and says nothing about the rest.

## What non-compliance looks like

A service provider answers every PATCH with 501, and a client that adds a hundred people to a Group of fifty thousand has to send the full member list back, a hundred times if it works one person at a time. That is allowed by the SHOULD, as long as `patch.supported` is `false`. The harder fault is a configuration that disagrees with the endpoint: `patch.supported` is `true`, the client builds its synchronisation on PATCH, and the endpoint refuses `remove` or ignores it.

## How ProtocolSoup tests it

`handlePatchUser` and `handlePatchGroup` in `handlers.go` take the request. `parsePatchRequest` and `applyPatch` in `patch.go` read the operations and apply them in order.

`TestPatchOperations` sends twelve PATCH requests to two Users with `add`, `replace` and `remove` operations: on single-valued, complex and multi-valued attributes, on values picked by a filter, with no `path`, and on an attribute named by its schema URI. Each is answered 200, and the test checks the attribute that was changed. `TestGroupMembership` adds a User to a Group with PATCH and finds two members, then removes that User by a `members[value eq ...]` path and finds only the first. `TestServiceProviderConfigAttributes` reads `ServiceProviderConfig` and asserts that `patch.supported` is present as a Boolean. `TestServiceProviderConfigNamesWhatIsSupported` asserts the value, which `discovery.go` sets: `patch.supported` is `true`.

The captured passing exchange is `modified-with-patch`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created that replaces the title, and the service provider answers 200 with the User and its new title. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
