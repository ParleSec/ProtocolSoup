---
id: scimp-008
name: readOnly attributes in a POST body are ignored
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
    sections: ["3.3"]
assertion_text: >-
  In the request body, attributes whose mutability is "readOnly" (see Sections
  2.2 and 7 of [RFC7643]) SHALL be ignored.
summary: A service provider ignores readOnly attributes in the body of a SCIM POST and creates the resource with its own values.
aliases:
  - readOnly attributes
  - client-supplied id
  - meta.created in a POST
  - groups on a User
  - mutability
---
## What this requires

RFC 7644 Section 3.3 lists how a service provider processes the attributes of a create request. The first rule: "In the request body, attributes whose mutability is "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be ignored."

Ignored means that the request still succeeds. The service provider does not answer 400 because the body holds an `id`; it creates the resource, uses its own value and says nothing about the one it was sent. On a User the `readOnly` attributes are `id`, `meta` with all its sub-attributes, and `groups`. The rule reaches sub-attributes too. RFC 7643 Section 4.3 says of the `displayName` of a User's `manager`: "This attribute is OPTIONAL, and mutability is "readOnly"."

## Why it exists

A `readOnly` value is one the service provider vouches for: which identifier names the resource, when it was created, which Groups the User is in. If a create request could set `groups`, a client could write a membership that no Group resource holds. Refusing the request would close that gap as well, but it would put a burden on the client. Section 3.1 makes the point for PUT: "There is no need for a SCIM client to discover which attributes are "readOnly", and the client does not need to remove them from a PUT request in order to be accepted."

## What non-compliance looks like

A client copies a User from one service provider to another by posting the representation it retrieved. A service provider that honours `readOnly` attributes stores the foreign `id` and `meta.created`, and shows the `groups` of the old system on the new User. An application that reads `groups` to decide access then grants it on the strength of a value a client made up. A service provider that errs the other way answers 400 because the body has an `id`.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` decodes the body and passes it to `CreateUser` in `storage.go`, which issues a new `id`, replaces `meta` and drops `groups`. `schema.go` and `discovery.go` define the mutability of each attribute.

The rule is applied to sub-attributes as well. `checkUser` in `handlers.go` drops a `manager.displayName` the client sent, and `describeUser` puts the manager's own `displayName` in the response when `manager.value` is the `id` of a User here. The `display` of a Group member, which this service provider's own Group schema marks `readOnly`, is set by `checkGroup` to the member User's `displayName`.

`TestClientCannotSetReadOnlyAttributes` creates a User whose body carries an `id`, a `meta` with a `resourceType` of `Group`, a creation time in 1999, a foreign `location` and a `version`, and a `groups` value. It asserts 201, an `id` other than `client-chosen-id`, a `meta.resourceType` of `User`, a `meta.version` of `W/"1"`, a `meta.location` under this service provider's base URI, and no `groups`. It also asserts that `meta.created` is not the time the client sent and that `meta.lastModified` equals it. `TestReadOnlySubAttributesAreIgnored` creates a User with a `manager.displayName` and a Group with a member's `display`, both made up by the client. It asserts 201 for each, with the `displayName` of the User referred to in place of the client's value. A PUT and a GET of each resource show the same.

The captured passing exchange is `read-only-attributes-ignored`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with POST. The body carries an `id`, a `meta.created` and a `groups` value, all `readOnly`. The service provider answers 201, and the User it returns has an `id` and a creation time of its own and no `groups`. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts or does, and no request a client sends is refused under it.
