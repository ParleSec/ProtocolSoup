---
id: scims-068
name: A readOnly attribute is not modified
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
normative_level: SHALL NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  readOnly The attribute SHALL NOT be modified.
summary: A client cannot change a readOnly attribute, so POST and PUT ignore a value sent for one and PATCH refuses it.
aliases:
  - readOnly
  - mutability
  - id is readOnly
  - meta.created
  - read-only attribute PATCH
---
## What this requires

RFC 7643 Section 7 defines the first keyword of `mutability` in one sentence: "readOnly The attribute SHALL NOT be modified." They include `id`, everything in `meta`, and a User's `groups`.

RFC 7644 says how a service provider keeps the rule, and the answer depends on the method. For POST, Section 3.3: "In the request body, attributes whose mutability is "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be ignored." For PUT, Section 3.5.1: "readOnly Any values provided SHALL be ignored." For PATCH, Section 3.5.2 gives the example "a client MUST NOT modify an attribute that has mutability "readOnly" or "immutable"", and an operation that is not compatible with an attribute's mutability "SHALL return the appropriate HTTP response status code and a JSON detail error response as defined in Section 3.12". That error is 400 with the `scimType` `mutability`.

## Why it exists

These attributes state facts only the service provider knows: which identifier it issued, when it created the resource, which Groups the User is in. A client that could write them could claim membership of a Group without touching the Group. The split between ignoring and refusing follows from how the methods work. A client that sends PUT usually returns the whole resource it read, and RFC 7644 Section 3.1 says "the client does not need to remove them from a PUT request in order to be accepted". A PATCH operation names its target, so one aimed at a `readOnly` attribute is a mistake the client needs to hear about.

## What non-compliance looks like

A client sends `PUT /Users/{id}` with another `id` in the body, and the service provider stores it. The resource's address no longer matches its `id`, and every other client loses track of the User. In a second form, a PATCH that replaces `id` is answered 200 with nothing changed, and the client records a change that never happened.

## How ProtocolSoup tests it

For PATCH, `target` in `patch.go` finds the definition of the attribute a path names and returns `ErrMutability` when the attribute or the sub-attribute is `readOnly`. `handlePatchUser` in `handlers.go` then answers 400 `mutability` before anything is stored. For POST and PUT, the handlers pass the User to `CreateUser` and `UpdateUser` in `storage.go`, which set `id` and `meta` themselves and clear `groups`. `checkUser` and `checkGroup` in `handlers.go` drop a client's `manager.displayName` and member `display`, and the response gives the `displayName` of the User referred to, if there is one. Inside the complex value of a PATCH operation, such a sub-attribute is dropped and not refused.

`TestPatchRespectsMutability` sends nine PATCH requests and asserts 400 `mutability` for each. Six aim at `readOnly` attributes: a replace and a remove of `id`, a replace of `meta.created`, an add to and a remove of a User's `groups`, and an `id` inside a value with no path. `TestClientCannotSetReadOnlyAttributes` creates a User with an `id`, a `meta` and a `groups` of the client's choosing. It asserts 201 with an `id`, a `meta.resourceType`, a `meta.version`, a `meta.location` and creation and modification times from the service provider, and no `groups`. `TestReplacingAUserKeepsItsIdentityAndCreationTime` sends a PUT with another `id` and a `groups` value, and asserts 200 with the original `id` and `meta.created` and no `groups`. `TestReplaceTakesTheNewValuesAndIgnoresMeta` sends a PUT with a `meta` of the client's own. The new `displayName` and `emails` are taken, and none of the `meta` values it sent is. `TestReadOnlySubAttributesAreIgnored` sends both sub-attributes with POST, with PUT and with PATCH. Each response and a later GET give the referenced User's own `displayName`.

The captured passing exchange is `read-only-values-not-modified`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, replaces a User it created with a PUT whose body gives another `id` and another `meta.created`. The service provider answers 200, and the User it returns has the `id` and the creation time it had. The captured failing exchange is `patch-of-a-read-only-attribute`. The client sends a PATCH to a User it created that replaces the `id`, and the service provider answers 400 with the `scimType` `mutability`. In both, the token request, the set-up and the clean-up are not recorded.
