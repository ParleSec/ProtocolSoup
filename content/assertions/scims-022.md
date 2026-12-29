---
id: scims-022
name: A client does not specify the id
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
  - scim-client
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["3.1"]
assertion_text: >-
  The value of the "id" attribute is always issued by the service provider and
  MUST NOT be specified by the client.
summary: The service provider issues every id. A client does not choose one, and a service provider ignores an id a client sends when it creates a resource.
aliases:
  - client-supplied id
  - readOnly id
  - id in a POST body
  - choose resource id
---
## What this requires

RFC 7643 Section 3.1: "The value of the "id" attribute is always issued by the service provider and MUST NOT be specified by the client."

The rule binds both sides. A client leaves `id` out of what it creates and keeps its own identifier in `externalId`. A service provider issues the value itself and does not take one from the request. It does not have to refuse the request: `id` has a mutability of `readOnly`, and RFC 7644 Section 3.3 says "In the request body, attributes whose mutability is "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be ignored."

## Why it exists

The `id` has to be unique across everything the service provider holds, and has to stay with its resource. Only the service provider can see the whole set, so only it can promise that. A client that picked values could collide with a resource it cannot see, or pick the `id` of a resource that was deleted. A client's own key already has an attribute, `externalId`, whose uniqueness is the client's concern.

## What non-compliance looks like

A client copies a User it read from one service provider and posts it to another with the first one's `id`. A service provider that stores what it is sent answers 201 with that `id`. It now holds an identifier it never issued, and a second client that posts the same value either overwrites the first User or gets an error that names an attribute it should not have been able to set. A client that assumes its `id` was kept has the opposite fault: it sends its next request to `/Users/` followed by its own value and is answered 404.

## How ProtocolSoup tests it

ProtocolSoup is on both sides of this rule. As a service provider, `handleCreateUser` in `handlers.go` passes the User to `CreateUser` in `storage.go`, which puts a new UUID in place of any `id` in the body. As a client, its outbound provisioning passes each User through `outboundUserCopy` in `client.go`, which clears `id`, `meta`, `groups` and `password`, and puts the local `id` in `externalId` when the User has none.

`TestClientCannotSetReadOnlyAttributes` posts a User with `"id":"client-chosen-id"` and asserts 201 with a different, non-empty `id`. `TestHandleClientProvisionStripsServerManagedFieldsAndNormalizesTarget` covers the client side. It has ProtocolSoup provision a User whose local `id` is `local-forged-id` to a test server, and asserts that the POST that server receives has no `id`, `meta` or `groups`, and has `local-forged-id` as its `externalId`.

The captured passing exchange is `client-chosen-id-is-ignored`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST, and the body carries an `id` the client chose. The service provider answers 201 and issues an `id` of its own. The token request and the clean-up are not recorded. There is no captured failing exchange. As a service provider, ProtocolSoup refuses no request for carrying an `id`. As a client, it sends SCIM requests only when a visitor has it provision a User, or synchronize its Users, to a service provider the visitor names, and a capture reaches only ProtocolSoup's own apps. The Go test above shows that side.
