---
id: scimp-110
name: ResourceTypes and Schemas are listed in a ListResponse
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["4"]
assertion_text: >-
  When returning multiple ResourceTypes or Schemas, the message form described
  by the "urn:ietf:params:scim:api:messages:2.0:ListResponse" (ListResponse)
  form SHALL be used as shown in Figure 3 and in Figure 9 below.
summary: A response that holds several ResourceTypes or Schemas uses the ListResponse message form.
aliases:
  - /ResourceTypes endpoint
  - urn:ietf:params:scim:api:messages:2.0:ListResponse
  - resource type discovery
  - totalResults
---
## What this requires

RFC 7644 Section 4: "When returning multiple ResourceTypes or Schemas, the message form described by the "urn:ietf:params:scim:api:messages:2.0:ListResponse" (ListResponse) form SHALL be used as shown in Figure 3 and in Figure 9 below."

A GET to `/ResourceTypes` or `/Schemas` therefore returns the same envelope as a query of `/Users`: `schemas` with the ListResponse URI, `totalResults`, and the objects themselves in `Resources`. The envelope is for the list only. For one named object the section says: "In cases where a request is for a specific "ResourceType" or "Schema", the single JSON object is returned in the same way that a single User or Group is retrieved, as per Section 3.4.1."

## Why it exists

A client already has code that reads a ListResponse, because every query returns one. Using it for discovery means that the client needs no second parser, and that `totalResults` lets it check that it has read the whole list. The `schemas` value also separates a list from a single object. Without that, a client that asked for `/ResourceTypes` would have to guess the shape from the members it found.

## What non-compliance looks like

`GET /ResourceTypes` returns a JSON array of two objects. The client decodes the response into its list type, which fails, or finds no `Resources` and concludes that the service provider has no resource types. It then never learns the endpoint for Groups and provisions none. A service provider with a single resource type sometimes returns that object on its own from the list endpoint, and breaks the same clients.

## How ProtocolSoup tests it

`GetResourceTypes` and `GetSchemas` in `discovery.go` build the objects. `handleResourceTypes` and `handleSchemas` in `handlers.go` put them in a ListResponse with `totalResults` and `itemsPerPage` set to their number. `handleResourceType` and `handleSchema` return one object without the envelope.

Both tests read their list through a helper that requires the ListResponse URI as the only `schemas` value and a `totalResults` equal to the number of `Resources`. `TestResourceTypesNameTheirSchemas` retrieves `/scim/v2/ResourceTypes` and asserts two resource types, each with a name, a description, an endpoint that answers 200 and a `schema` that `/Schemas` lists. It then retrieves each one by name and asserts that the response has no `Resources`. `TestSchemasAreListedAndDescribeTheirAttributes` does the same for `/scim/v2/Schemas`: the list holds User, Group and the enterprise User extension, and each one retrieved by its URI is a single object.

The captured passing exchange is `resource-types-in-a-list-response`. The conformance client, with an access token for the seeded SCIM client, sends a GET to `/ResourceTypes`. The response is a ListResponse that holds the two resource types, User and Group. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
