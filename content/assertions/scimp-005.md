---
id: scimp-005
name: Message schemas are not discoverable at /Schemas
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
normative_level: SHALL NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.1"]
assertion_text: >-
  As SCIM protocol messages are fixed and defined by SCIM specifications and
  registered extensions, SCIM message schemas using the above prefix URN SHALL
  NOT be discoverable using the "/Schemas" endpoint.
summary: The /Schemas endpoint describes resource schemas only; the schemas of SCIM messages such as ListResponse and PatchOp are never listed or served there.
aliases:
  - message schema discovery
  - /Schemas endpoint
  - urn:ietf:params:scim:api:messages:2.0
  - ListResponse schema
  - PatchOp schema
---
## What this requires

RFC 7644 Section 3.1: "As SCIM protocol messages are fixed and defined by SCIM specifications and registered extensions, SCIM message schemas using the above prefix URN SHALL NOT be discoverable using the "/Schemas" endpoint."

The prefix is the one the sentence before it sets for a message: a JSON object that "contains a "schemas" attribute with a URI whose namespace prefix MUST begin with "urn:ietf:params:scim:api:"." ListResponse, SearchRequest, PatchOp, BulkRequest, BulkResponse and Error all have URIs under it. A service provider leaves every one of them out of the list at `/Schemas`, and does not serve one at `/Schemas/{id}` either. What the endpoint does return is resource schemas: "Responses from this endpoint describe the schema supported by a service provider, including attribute characteristics such as cardinality, case-exactness, mutability, uniqueness, returnability, and whether or not attributes are required."

## Why it exists

Resource schemas and message schemas both appear in an attribute named `schemas`, so the two are easy to mix. They differ in who decides them. The attributes of a User can vary: "SCIM clients should expect that some attribute schema may change from service provider to service provider, particularly across administrative domains." That is what discovery is for. The members of a PatchOp or a ListResponse are fixed by the specification, so there is nothing for a client to find out. A service provider that listed them would suggest that its messages are negotiable, and a client that treats each entry at `/Schemas` as a set of resource attributes would build an attribute mapping for a message.

## What non-compliance looks like

A client sends `GET /Schemas` to learn which attributes it can provision. Among the User and Group schemas it finds an entry whose `id` is `urn:ietf:params:scim:api:messages:2.0:PatchOp`, with `Operations` described as an attribute. The client offers it as something to map identity data to. Or a client sends `GET /Schemas/urn:ietf:params:scim:api:messages:2.0:ListResponse`, is answered 200, and from then on depends on a document that other service providers do not have.

## How ProtocolSoup tests it

`GetSchemas` in `discovery.go` returns three schemas: User, Group and the enterprise User extension. `handleSchemas` in `handlers.go` puts them in a list response. `handleSchema` looks one up with `GetSchema`, which knows the same three URIs and returns nothing for any other, and the handler then answers 404.

`TestMessageSchemasAreNotDiscoverable` reads `/Schemas` and asserts that no `id` in the list starts with `urn:ietf:params:scim:api:`. It then sends a GET to `/Schemas/{id}` for five message URIs, ListResponse, PatchOp, BulkRequest, Error and SearchRequest, and asserts 404 with a `status` of `404` in the body of each response.

The captured passing exchange is `no-message-schema-listed`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a GET to `/Schemas`, and no schema in the list has an `id` under `urn:ietf:params:scim:api:`, the prefix of the message schemas. The captured failing exchange is `message-schema-asked-for`. The same kind of client sends a GET to `/Schemas` for the ListResponse message schema, by its URI, and the service provider answers 404. For both, the token request is not recorded.
