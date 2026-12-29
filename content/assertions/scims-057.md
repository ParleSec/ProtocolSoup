---
id: scims-057
name: A ResourceType names its endpoint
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
  endpoint The resource type's HTTP-addressable endpoint relative to the Base
  URL of the service provider, e.g., "Users". REQUIRED.
summary: Each ResourceType gives the endpoint of its resources relative to the Base URL, so a client can build the URL instead of guessing it.
aliases:
  - ResourceType endpoint
  - SCIM Base URL
  - /Users endpoint
  - /ResourceTypes
---
## What this requires

RFC 7643 Section 6 defines the attribute: "endpoint The resource type's HTTP-addressable endpoint relative to the Base URL of the service provider, e.g., "Users". REQUIRED."

A service provider states in each resource type where its resources are served. The value is not a full URL. The client appends it to the Base URL it was configured with. The definition writes the example without a slash, and the representation in Section 8.6 of the same RFC has `/Users` with one, so a client should handle both and end up with exactly one slash between the two parts. Verified erratum 8475 adds that the attribute has a `uniqueness` of `server` and is case-exact. Two resource types of one service provider cannot share an endpoint, and `/users` is not the same value as `/Users`.

## Why it exists

The endpoint cannot be derived from the name. `User` becomes `Users`, but a resource type of the service provider's own may have an irregular plural or no plural at all. RFC 7644 Section 4 describes what the discovery document is for: "Each resource type defines the endpoints, the core schema URI that defines the resource, and any supported schema extensions." Keeping the value relative means that it stays correct when the same service provider is reached under several host names or a version segment is part of the Base URL.

## What non-compliance looks like

A service provider lists a resource type without an `endpoint`. The client adds an `s` to the name, requests the result and gets 404. A client can also go wrong with a correct value. If the Base URL is `https://example.com/scim/v2` and the client resolves `/Users` as an absolute path, it requests `https://example.com/Users`, which lies outside the SCIM service. The value is relative to the Base URL, so the two are joined: `https://example.com/scim/v2/Users`.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` gives the `User` resource type the endpoint `/Users` and the `Group` resource type the endpoint `/Groups`. `handleResourceTypes` in `handlers.go` returns them, and `RegisterRoutes` in `plugin.go` serves both paths under `/scim/v2`.

`TestResourceTypesNameTheirSchemas` sends a GET to `/scim/v2/ResourceTypes`, asserts two resource types, and asserts that the `endpoint` of each is a slash, its name and an `s`. It then uses the value as a client would. It appends the endpoint to `/scim/v2`, sends a GET with `count=0`, and asserts 200, so an endpoint that is listed and not served fails the test. `TestResourceTypeNamesAndEndpointsAreUnique` retrieves the same list and fails if an `endpoint` is empty or is given to two resource types.

The captured passing exchange is `resource-type-endpoints`. The conformance client sends a GET to `/ResourceTypes`. Each resource type in the list names its endpoint, relative to the Base URL: `/Users` for User and `/Groups` for Group. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
