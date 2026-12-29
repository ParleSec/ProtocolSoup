---
id: scims-058
name: A ResourceType schema equals the id of a Schema resource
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
  schema The resource type's primary/base schema URI, e.g.,
  "urn:ietf:params:scim:schemas:core:2.0:User". This MUST be equal to the "id"
  attribute of the associated "Schema" resource. REQUIRED.
summary: The schema URI a ResourceType gives as its base schema is the id of a Schema resource the service provider publishes at /Schemas.
aliases:
  - ResourceType schema
  - /ResourceTypes
  - /Schemas
  - base schema URI
---
## What this requires

RFC 7643 Section 6 defines the attribute in a list of the singular attributes of a ResourceType, so the statement begins with its name: "schema The resource type's primary/base schema URI, e.g., "urn:ietf:params:scim:schemas:core:2.0:User". This MUST be equal to the "id" attribute of the associated "Schema" resource. REQUIRED."

A service provider that lists a resource type at `/ResourceTypes` therefore has to publish the matching Schema resource, and the two URIs have to be the same string. Section 7 states the other half: "For every schema URI used in a resource object, there is a corresponding "Schema" resource." RFC 7644 Section 4 says where the client finds it: "Individual schema definitions can be returned by appending the schema URI to the /Schemas endpoint."

## Why it exists

The `schema` value is the only link between a resource type and the definition of its attributes. A client reads `/ResourceTypes` to learn that Users exist and where, then follows `schema` to learn which attributes a User has, which of them are required and which it may change. If the URI names no Schema resource, the client knows the endpoint and nothing about what to send to it. The same URI also goes in the `schemas` attribute of every resource. Section 3 says of the resource type's `schema`: "This same value is also present in the resource's "schemas" attribute." A URI that differs between the two endpoints leaves the client unsure which one to send.

## What non-compliance looks like

A client sends `GET /ResourceTypes` and reads a User resource type whose `schema` is a vendor URI, or the core User URI with a different version or a typing error. It sends `GET /Schemas/` followed by that URI and gets 404, or searches the `/Schemas` list and finds no such `id`. A client that builds its attribute mapping from discovery stops there. A client that falls back on a built-in copy of the core schema goes on with characteristics this service provider may not apply.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` gives the User resource type the `schema` `urn:ietf:params:scim:schemas:core:2.0:User` and the Group resource type `urn:ietf:params:scim:schemas:core:2.0:Group`. `GetSchema` in the same file sets the `id` of each Schema resource from the same constants, `SchemaURNUser` and `SchemaURNGroup`, so the two endpoints cannot disagree.

`TestResourceTypesNameTheirSchemas` sends `GET /scim/v2/Schemas` and collects the `id` of every Schema in the list. It then sends `GET /scim/v2/ResourceTypes`, requires exactly two resource types, and asserts that the `schema` of each is one of the collected ids. It also asserts that each resource type has a name, a description and an endpoint, and that a GET of that endpoint is answered 200.

The captured passing exchange is `resource-type-schema-is-published`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/ResourceTypes`, and then a GET to `/Schemas` with the URI the User resource type gives as its schema. The service provider answers 200 with the Schema resource whose `id` is that URI. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
