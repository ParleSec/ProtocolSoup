---
id: scims-055
name: A ResourceType has the name meta.resourceType refers to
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
    sections: ["6"]
assertion_text: >-
  name The resource type name. When applicable, service providers MUST specify
  the name, e.g., "User" or "Group". This name is referenced by the
  "meta.resourceType" attribute in all resources. REQUIRED.
summary: Each ResourceType has a name such as User or Group, and meta.resourceType of every resource of that type refers to it.
aliases:
  - ResourceType name
  - meta.resourceType
  - /ResourceTypes
  - resource type User Group
---
## What this requires

RFC 7643 Section 6 defines the attribute: "name The resource type name. When applicable, service providers MUST specify the name, e.g., "User" or "Group". This name is referenced by the "meta.resourceType" attribute in all resources. REQUIRED."

A service provider gives each resource type it lists at `/ResourceTypes` a `name`, and uses the same string in the `meta.resourceType` of each resource of that type. The match is exact, letter for letter. Section 3.1 describes the other end of the reference, `meta.resourceType`, as "The name of the resource type of the resource." and gives it "caseExact" as "true". Verified erratum 8475 adds the same precision to the definition of `name`: the attribute has a `uniqueness` of `server` and is case-exact. Two resource types of one service provider therefore cannot share a name.

## Why it exists

A client that queries the Base URI, or reads the result of a search across types, gets resources of several kinds in one list. `meta.resourceType` says which kind each one is, and it does so by name. That name means something only if the client can look it up, and `/ResourceTypes` is where it finds the endpoint, the schema and the extensions of the type. If the two strings differ, or if two types share one, the client can read the resource but cannot tell where to send a change to it.

## What non-compliance looks like

A service provider lists a resource type with the name `User` and returns Users whose `meta.resourceType` is `user` or `Users`. A client that indexes the resource types by name finds no entry and drops the resource, or stops with an error. Another service provider leaves `name` out and gives only an `id`. Section 6 says of the `id` that "This is often the same value as the "name" attribute.", so a client that falls back to it works with some service providers and fails with others.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` defines two resource types, with the names `User` and `Group`. `handleResourceTypes` in `handlers.go` returns them as a list, and `handleResourceType` returns one of them.

`TestResourceTypesNameTheirSchemas` sends a GET to `/scim/v2/ResourceTypes` and asserts two resource types, each with a non-empty `name`. For each it also retrieves `/scim/v2/ResourceTypes/` followed by the name, and asserts that a single object with that `name` comes back and not a list. It then creates a User and asserts that its `meta.resourceType` is `User`. `TestResourceTypeNamesAndEndpointsAreUnique` retrieves the same list and fails if a `name` is empty or is given to two resource types.

The captured passing exchange is `resource-type-names`. The conformance client sends a GET to `/ResourceTypes`. The list holds the resource types named User and Group, the names the `meta.resourceType` of a resource refers to. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
