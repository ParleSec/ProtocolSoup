---
id: scimp-108
name: /ServiceProviderConfig returns the ServiceProviderConfig schema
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
  This endpoint SHALL return responses with a JSON object using a "schemas"
  attribute of "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig".
summary: "The response of /ServiceProviderConfig is a JSON object whose schemas attribute holds urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig."
aliases:
  - ServiceProviderConfig schema URI
  - ServiceProviderConfig endpoint
  - SCIM service provider discovery
  - SCIM feature discovery
---
## What this requires

RFC 7644 Section 4, on `/ServiceProviderConfig`: "This endpoint SHALL return responses with a JSON object using a "schemas" attribute of "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"."

The response is one JSON object that describes the service provider, not a ListResponse with one entry. Its `schemas` attribute holds that URI. The rest of the object is defined elsewhere: "The attributes returned in the JSON object are defined in Section 5 of [RFC7643]." They say which optional features are supported, `patch`, `bulk`, `filter`, `changePassword`, `sort` and `etag`, with the limits that apply and the authentication schemes accepted.

## Why it exists

A client reads this document before it does anything else, to decide whether it may send a PATCH, how many operations fit in a bulk request and how to authenticate. The `schemas` value tells it what it is reading. Every SCIM object says so in the same way, so a client can check that it has a configuration of version 2 and not an error, a list, or some other JSON that happened to come back with 200.

## What non-compliance looks like

A client sends `GET /ServiceProviderConfig` and gets a ListResponse with the configuration inside `Resources`. It looks for `patch` at the top level, finds nothing, concludes that PATCH is not supported, and falls back to replacing whole resources with PUT. Or the object has no `schemas`, or an earlier version's URI, and a client that validates what it reads refuses to connect.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` builds the object, with the ServiceProviderConfig URI as its one `schemas` value. `handleServiceProviderConfig` in `handlers.go` writes it as a single JSON object. The endpoint is the only SCIM endpoint here that needs no access token.

`TestServiceProviderConfigAttributes` retrieves `/scim/v2/ServiceProviderConfig` and asserts that `schemas` has exactly one value and that it is the URI above. It goes on to assert that `supported` is a Boolean for each of the six features, that `bulk.maxOperations`, `bulk.maxPayloadSize` and `filter.maxResults` are the limits the code enforces, and that each entry of `authenticationSchemes` has a `type`, a `name` and a `description`.

The captured passing exchange is `configuration-schema`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/ServiceProviderConfig`. The `schemas` of the response holds the ServiceProviderConfig URI. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
