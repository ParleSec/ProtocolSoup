---
id: scims-059
name: A schema extension URI equals the id of a Schema resource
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
  schema The URI of an extended schema, e.g., "urn:edu:2.0:Staff". This MUST
  be equal to the "id" attribute of a "Schema" resource. REQUIRED.
summary: Each schema extension a ResourceType lists has the id of a Schema resource the service provider publishes.
aliases:
  - schemaExtensions
  - enterprise User extension
  - urn:ietf:params:scim:schemas:extension:enterprise:2.0:User
  - schema extension URI
---
## What this requires

RFC 7643 Section 6 lists this under `schemaExtensions`, as the first of the two sub-attributes of each entry: "schema The URI of an extended schema, e.g., "urn:edu:2.0:Staff". This MUST be equal to the "id" attribute of a "Schema" resource. REQUIRED."

`schemaExtensions` itself is optional. RFC 7643 describes it as "A list of URIs of the resource type's schema extensions." Once a service provider lists an extension there, two things follow. The entry has to carry a `schema`, and a Schema resource with exactly that `id` has to be published, just as for the resource type's base schema.

## Why it exists

An extension's attributes do not sit beside the core ones. Section 3 says: "Unlike core attributes, extended attributes are kept in their own sub-attribute namespace identified by the schema extension URI." So the URI is not only a pointer to documentation. It is the JSON member name a client writes the attributes under, and a value it adds to `schemas`. A client that has never met the extension can learn its attributes only from the Schema resource. If the URI in `schemaExtensions` leads to no Schema, the client knows that extra attributes exist and cannot find out what they are.

## What non-compliance looks like

A service provider supports department and cost centre for its Users and advertises an extension URI at `/ResourceTypes`, but its `/Schemas` list holds only the User and Group schemas. A client that follows the extension URI gets 404. It then drops the extended attributes, so department never reaches the service provider, or it guesses the names and the service provider discards or refuses them. A mismatch in the URI alone does the same harm: the client writes the attributes under the URI from one endpoint, and the service provider looks for them under the other.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` gives the User resource type one entry in `schemaExtensions`, whose `schema` is `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`. `getEnterpriseUserSchema` in the same file builds the Schema resource, and its `id` comes from the same constant, `SchemaURNEnterpriseUser`. The Group resource type has no extension.

`TestResourceTypesNameTheirSchemas` collects the `id` of every Schema that `GET /scim/v2/Schemas` lists. For each entry in the `schemaExtensions` of each resource type it asserts that `schema` is one of those ids and that `required` is a Boolean.

The captured passing exchange is `schema-extension-is-published`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/ResourceTypes`, and then a GET to `/Schemas` with the URI of the User resource type's schema extension. The service provider answers 200 with the Schema resource whose `id` is that URI. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
