---
id: scims-063
name: A Schema resource has a description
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
    sections: ["7"]
assertion_text: >-
  description The schema's human-readable description. When applicable,
  service providers MUST specify the description. OPTIONAL.
summary: Each Schema resource a service provider publishes carries a human-readable description of the schema.
aliases:
  - Schema description
  - human-readable schema description
  - /Schemas description
---
## What this requires

RFC 7643 Section 7 defines the `description` of a Schema resource: "description The schema's human-readable description. When applicable, service providers MUST specify the description. OPTIONAL."

As with `name`, the attribute is optional in the definition of a Schema resource, and the service provider has a duty all the same. When a description applies, it MUST be given. This `description` is about the schema as a whole. The description of each single attribute is a separate requirement of the same section, met inside `attributes`. RFC 7643 sets no wording and no length. The text only has to be there and to be readable by a person.

## Why it exists

A client can discover schemas it was not built for, and RFC 7644 Section 3.1 warns that definitions vary: "SCIM clients should expect that some attribute schema may change from service provider to service provider, particularly across administrative domains." For a schema a client has never met, the URI says who defined it and little about what it holds. The description is the one place where the service provider can say what the schema is for, at the point where a person decides whether to map to it. If it is missing, that person has to look for documentation outside the protocol.

## What non-compliance looks like

`GET /Schemas` returns a Schema for a service provider's own extension with an `id`, a `name` and a list of `attributes`, and no `description`. Nothing fails on the wire. The client shows the extension with no explanation, and the administrator either leaves it unmapped or guesses at its purpose. An empty string is no better: the member is present, and the service provider has still specified no description.

## How ProtocolSoup tests it

The builder functions in `discovery.go` set the text. `getUserSchema` gives `User Account`, `getGroupSchema` gives `Group`, and `getEnterpriseUserSchema` gives `Enterprise User Extension`. `handleSchemas` in `handlers.go` returns the three Schema resources in a ListResponse, and `handleSchema` returns one by its URI.

`TestSchemasAreListedAndDescribeTheirAttributes` sends `GET /scim/v2/Schemas` and asserts that every Schema in the list has a non-empty `description`, in the same check as its `id` and `name`. It also asserts that the User, Group and enterprise User schemas are all in the list. The test requires that the text is present, not that it has a given wording.

The captured passing exchange is `schema-descriptions`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas`. Each schema in the list has a description. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
