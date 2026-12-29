---
id: scims-056
name: A ResourceType has a description
protocols:
  - scim
use_cases:
  - user-provisioning
  - discovery
actors:
  - scim-service-provider
patterns:
  - back-channel
  - metadata-discovery
problem_domains:
  - provisioning
  - discovery
normative_level: MUST
normative_anchors:
  - rfc: RFC 7643
    sections: ["6"]
assertion_text: >-
  description The resource type's human-readable description. When applicable,
  service providers MUST specify the description. OPTIONAL.
summary: A service provider gives each ResourceType a human-readable description, even though the attribute is also marked OPTIONAL.
aliases:
  - ResourceType description
  - /ResourceTypes
  - resource type metadata
  - human-readable description
---
## What this requires

RFC 7643 Section 6 defines the attribute: "description The resource type's human-readable description. When applicable, service providers MUST specify the description. OPTIONAL."

The definition holds two keywords that pull in different directions. The attribute is OPTIONAL, so a client cannot treat a resource type without one as malformed. The service provider still MUST specify it when it is applicable, and the text does not say when it is not. The safe reading for a service provider is to describe every resource type it lists. The safe reading for a client is to accept one that has no description. The text is for people, so it needs no particular format, and a client should not derive behaviour from it.

## Why it exists

A client can discover resource types it has never heard of. For `User` and `Group` the name is enough. A service provider can define others, and a name such as `Entitlement` or `Site` tells an administrator little about what would be provisioned there. The schema URI is an identifier and not an explanation. The description is the one attribute of a resource type written for the person who decides whether to map it, and that person sees it in the client's interface, not in the service provider's documentation.

## What non-compliance looks like

A service provider lists a resource type of its own with a `name`, an `endpoint` and a `schema`, and no `description`. The setup screen of a client shows a bare name, and the administrator either skips a type that was needed or maps a type that was not. The fault on the client side is to insist on the attribute. A client that rejects the whole `/ResourceTypes` response because one entry has no description loses the endpoints of all the others.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` gives the `User` resource type the description `User Account` and the `Group` resource type the description `Group`. `handleResourceTypes` in `handlers.go` returns both in a list.

`TestResourceTypesNameTheirSchemas` sends a GET to `/scim/v2/ResourceTypes`, asserts that the list has two resource types, and asserts for each that `description` is a string that is not empty. The same test checks the `name`, the `endpoint`, the `schema` and the schema extensions of each. A resource type added later without a description would fail it.

The captured passing exchange is `resource-type-descriptions`. The conformance client sends a GET to `/ResourceTypes`, and each resource type in the list has a description. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
