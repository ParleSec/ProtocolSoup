---
id: scims-017
name: The order of the schemas values changes nothing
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["3"]
assertion_text: >-
  Value order is not specified and MUST NOT impact behavior.
summary: The order of the URIs in a schemas array has no meaning, so a resource that lists its extension before its core schema is handled the same.
aliases:
  - order of schemas
  - extension before core schema
  - schemas array order
  - first schema is the base schema
---
## What this requires

RFC 7643 Section 3, on the `schemas` attribute: "Value order is not specified and MUST NOT impact behavior."

A User that names the enterprise extension and then the core schema is the same User as one that names them the other way round. A service provider accepts both and stores the same attributes. A client accepts either order in a response.

The first value is therefore not the base schema by position. Section 3.3 says how to find it: "In order to determine which URI value in the "schemas" attribute is the base schema and which is an extended schema for any given resource, the resource's "resourceType" attribute value MAY be used to retrieve the resource's "ResourceType" schema (see Section 6)."

## Why it exists

A JSON array has an order, so a reader may suppose that the order means something, and examples that put the core schema first strengthen the impression. An implementation that takes the first value as the base schema works with every sender that follows the habit. It fails with one that builds the array from a set or sorts it. The rule removes the assumption, and the resource type settles the question that position seemed to answer.

## What non-compliance looks like

A client sends `schemas` with the enterprise URI first. A service provider that reads only the first value takes the enterprise extension for the base schema, reports `userName` as an unknown attribute and answers 400. The same body with the two URIs swapped is answered 201. On the client side, a reader that compares the array with its own copy position by position sees a change after each read and sends an update that changes nothing.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` looks at each value on its own. It asks whether the resource type defines the URI, whether it has occurred before, and, at the end, whether the base schema was among them. None of the three depends on position.

`TestOrderAndCaseOfNamesDoNotMatter` creates two Users with the same name and enterprise attributes. The first names the core schema and then the extension, and the second names the extension and then the core schema. The second body also has its attributes in another order and some names in another letter case. The test asserts 201 for both, equal `name` objects, equal extension objects, and that each returned `schemas` array holds both URIs once, in either order.

The captured passing exchange is `schemas-in-either-order`. The conformance client creates a User with POST whose `schemas` names the enterprise User extension before the core User schema. The service provider answers 201 with the User and its extension. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider accepts, and no client request is refused under it.
