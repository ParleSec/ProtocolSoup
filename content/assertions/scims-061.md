---
id: scims-061
name: A Schema resource has its schema URI as id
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  id The unique URI of the schema. When applicable, service providers MUST
  specify the URI, e.g., "urn:ietf:params:scim:schemas:core:2.0:User". Unlike
  most other schemas, which use some sort of Globally Unique Identifier (GUID)
  for the "id", the schema "id" is a URI so that it can be registered and is
  portable between different service providers and clients. REQUIRED.
summary: The id of a Schema resource is the schema's own URI, so the same schema has the same id at every service provider.
aliases:
  - Schema id
  - schema URN
  - /Schemas/{id}
  - urn:ietf:params:scim:schemas:core:2.0:User
---
## What this requires

RFC 7643 Section 7 defines the `id` of a Schema resource: "id The unique URI of the schema. When applicable, service providers MUST specify the URI, e.g., "urn:ietf:params:scim:schemas:core:2.0:User". Unlike most other schemas, which use some sort of Globally Unique Identifier (GUID) for the "id", the schema "id" is a URI so that it can be registered and is portable between different service providers and clients. REQUIRED."

A service provider therefore does not issue an identifier for a schema the way it does for a User. It publishes the URI the schema is known by. That URI is also the last part of the resource's address. RFC 7644 Section 4 says "Individual schema definitions can be returned by appending the schema URI to the /Schemas endpoint." and gives `/Schemas/urn:ietf:params:scim:schemas:core:2.0:User` as the example.

## Why it exists

The statement gives its own reason: the `id` is a URI "so that it can be registered and is portable between different service providers and clients". A client written against the core User schema can ask any service provider for that schema by a name it already knows. The same URI appears in the `schemas` attribute of each resource and in the `schema` of each ResourceType, and it leads to one definition because the `id` is that URI. A locally generated identifier would break all three links, and each client would need a mapping table per service provider.

## What non-compliance looks like

`GET /Schemas` returns a list in which the User schema has an `id` such as a GUID, or the bare word `User`, with the URN in some other member or nowhere. A client that sends `GET /Schemas/urn:ietf:params:scim:schemas:core:2.0:User` gets 404. A client that searches the list for the URN it saw in a resource's `schemas` finds no match and concludes that the service provider does not support the schema it has just been sent.

## How ProtocolSoup tests it

`getUserSchema`, `getGroupSchema` and `getEnterpriseUserSchema` in `discovery.go` set `ID` to the schema URI. `handleSchemas` in `handlers.go` returns all three in a ListResponse. `handleSchema` takes the last part of the request path as a schema URI and passes it to `GetSchema`; a URI it does not know is answered 404.

`TestSchemasAreListedAndDescribeTheirAttributes` sends `GET /scim/v2/Schemas` and asserts that the `id` of every Schema begins with `urn:ietf:params:scim:schemas:`. It then sends a GET for each `id` appended to `/Schemas/` and asserts that the single object returned has that same `id`. Last, it asserts that the User, Group and enterprise User URIs are all in the list.

The captured passing exchange is `schema-ids-are-uris`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas`. The `id` of each schema in the list is its schema URI. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
