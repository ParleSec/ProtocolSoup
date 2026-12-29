---
id: scimp-109
name: /Schemas returns every supported schema in a ListResponse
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
  An HTTP GET to the endpoint "/Schemas" SHALL return all supported schemas in
  ListResponse format (see Figure 3).
summary: A GET to /Schemas returns every schema the service provider supports, schema extensions included, inside a ListResponse.
aliases:
  - /Schemas endpoint
  - SCIM schema discovery
  - ListResponse
  - enterprise User extension schema
---
## What this requires

RFC 7644 Section 4: "An HTTP GET to the endpoint "/Schemas" SHALL return all supported schemas in ListResponse format (see Figure 3)."

The word that carries weight is `all`. The list holds the schema of each resource type and each schema extension the service provider supports, each with its attribute definitions: "The contents of each schema returned are described in Section 7 of [RFC7643]." The container is the ListResponse message, so the definitions sit in `Resources` and `totalResults` counts them. A client that wants one schema asks for it by URI: "Individual schema definitions can be returned by appending the schema URI to the /Schemas endpoint."

ProtocolSoup reads the supported schemas as the ones its resource types name: User, Group and the enterprise User extension.

## Why it exists

SCIM lets a service provider leave out attributes, tighten their characteristics and add extensions. `/Schemas` is where a client learns what this one does: which attributes are required, which are case exact, which are never returned. An administrator's attribute mapping is built from that list. A schema that is supported but missing from it is invisible to the client, which has no other place in the protocol to read the definitions.

## What non-compliance looks like

`GET /Schemas` returns User and Group, while `/ResourceTypes` names the enterprise User extension as an extension of User. The client never offers `department` or `manager` for mapping, and those values are not provisioned. Another service provider returns a bare JSON array. The client looks for `Resources`, finds none and treats the list as empty.

## How ProtocolSoup tests it

`GetSchemas` in `discovery.go` returns the three definitions, and `handleSchemas` in `handlers.go` puts them in a ListResponse with `totalResults` and `itemsPerPage` set to their number. `GetSchema` returns one definition by its URI.

`TestSchemasAreListedAndDescribeTheirAttributes` retrieves `/scim/v2/Schemas` and requires the ListResponse URI alone in `schemas`, a `totalResults` equal to the number of `Resources`, and the URIs of all three schemas among them. For each schema it asserts an `id`, `name`, `description` and at least one attribute. Each attribute and sub-attribute must have a type RFC 7643 defines, a description and a permitted value for each characteristic the test checks. It then retrieves each schema by its URI and asserts that a single object comes back.

The captured passing exchange is `schemas-in-a-list-response`. The conformance client, with an access token for the seeded SCIM client, sends a GET to `/Schemas`. The response is a ListResponse that holds the three schemas the service provider supports: User, Group and the enterprise User extension. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
