---
id: scims-062
name: A Schema resource has a name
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
  name The schema's human-readable name. When applicable, service providers
  MUST specify the name, e.g., "User" or "Group". OPTIONAL.
summary: Each Schema resource a service provider publishes carries a human-readable name such as User or Group.
aliases:
  - Schema name
  - human-readable schema name
  - /Schemas name
  - EnterpriseUser
---
## What this requires

RFC 7643 Section 7 defines the `name` of a Schema resource: "name The schema's human-readable name. When applicable, service providers MUST specify the name, e.g., "User" or "Group". OPTIONAL."

The sentence holds two levels. The attribute is optional in the schema of a Schema resource, so a client cannot treat a Schema without a `name` as malformed. The service provider still has a duty: when a name applies, it MUST give one. A schema for Users or Groups plainly has a name, so a service provider that publishes such a schema and leaves `name` out does not meet the MUST. The value is a string for people to read. The identifier is `id`, which is the schema URI.

## Why it exists

A schema URI is precise and hard to read. `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` ends in the same word as the core User URI, and an administrator who maps attributes in a client's console has to tell the two apart. `name` gives the client something to show. The definition also keeps the roles separate: `id` is what software matches on, and `name` is what a person sees. Without a name from the service provider, each client invents a label from the URI, and two consoles show different names for one schema.

## What non-compliance looks like

`GET /Schemas` returns Schema resources with an `id` and `attributes` and no `name`. A client that lists the available schemas shows an empty row, or cuts the last part off each URI and shows `User` twice, once for the core schema and once for the enterprise extension. An administrator then maps a department to the wrong one. A client that requires a string in `name` may stop reading the list at the first Schema without it.

## How ProtocolSoup tests it

The three builder functions in `discovery.go` set the name: `getUserSchema` sets `User`, `getGroupSchema` sets `Group` and `getEnterpriseUserSchema` sets `EnterpriseUser`. `handleSchemas` in `handlers.go` returns all three in a ListResponse, and `handleSchema` returns one by its URI.

`TestSchemasAreListedAndDescribeTheirAttributes` sends `GET /scim/v2/Schemas` and asserts, for every Schema in the list, that `name` is a non-empty string, along with the `id` and the `description`. It asserts that the list includes the User, Group and enterprise User schemas, so the check covers all three. It does not compare the names with fixed values.

The captured passing exchange is `schema-names`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas`. Each schema in the list has a name. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
