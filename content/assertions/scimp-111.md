---
id: scimp-111
name: Discovery endpoints ignore sorting and pagination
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
  Query parameters described in Section 3.4.2, such as filtering, sorting, and
  pagination, SHALL be ignored.
summary: The discovery endpoints ignore the query parameters of Section 3.4.2, so count, startIndex and sortBy do not change the list they return.
aliases:
  - startIndex on /Schemas
  - count on /ResourceTypes
  - sortBy on discovery endpoints
  - pagination of /Schemas
---
## What this requires

RFC 7644 Section 4, after describing the lists that `/ResourceTypes` and `/Schemas` return: "Query parameters described in Section 3.4.2, such as filtering, sorting, and pagination, SHALL be ignored."

A service provider that receives `count`, `startIndex`, `sortBy` or `sortOrder` on one of these endpoints answers as though they were absent. It returns the whole list, and it does not refuse the request because of them. Filtering is named in the sentence too, and the next sentence gives it separate treatment: a request with a `filter` is one the service provider SHOULD answer with 403.

## Why it exists

The lists are short and describe the service provider itself, so a client needs all of them. A generic SCIM client may add its usual paging parameters to every GET. If one service provider honoured them here and another did not, a client that asked for a page would not know whether it held a page or the whole. With the parameters always ignored, every response is complete and `totalResults` equals the number of `Resources`.

## What non-compliance looks like

A client sends `GET /Schemas?startIndex=1&count=1` out of habit, and the service provider returns the first schema only. A client that does not expect paging on this endpoint takes the one schema for the full set, and Groups and extension attributes are missing from its attribute mapping. Another service provider answers the same request with 400 because it does not allow paging here, and discovery fails.

## How ProtocolSoup tests it

`handleSchemas` and `handleResourceTypes` in `handlers.go` look at one parameter of Section 3.4.2, `filter`, and only to refuse a request that has it. Otherwise each builds the full list from the published definitions and sets `totalResults` and `itemsPerPage` to its length.

`TestDiscoveryIgnoresSortingAndPagination` retrieves `/scim/v2/Schemas` and `/scim/v2/ResourceTypes` twice each. The second request adds `startIndex=2`, `count=1`, `sortBy=name`, `sortOrder=descending` and `attributes=name`. The test asserts 200, a `totalResults` equal to the number of `Resources`, and the same names in the same order both times, with at least two in each list.

The captured passing exchange is `pagination-and-sorting-ignored`. The conformance client, with an access token for the seeded SCIM client, sends a GET to `/Schemas?startIndex=2&count=1&sortBy=name&sortOrder=descending`. The request asks for one schema a page from the second on, sorted by name in descending order. The service provider ignores those parameters and returns the whole list of three. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
