---
id: scimp-037
name: A page holds no more results than count
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2.4"]
assertion_text: >-
  When specified, the service provider MUST NOT return more results than
  specified, although it MAY return fewer results.
summary: A SCIM list response never holds more resources than the count the client asked for, though it may hold fewer.
aliases:
  - count
  - SCIM page size
  - itemsPerPage
  - filter.maxResults
  - fewer results than count
---
## What this requires

The Default cell of `count` in Table 6 of RFC 7644 Section 3.4.2.4 begins with None and continues: "When specified, the service provider MUST NOT return more results than specified, although it MAY return fewer results." The cell ends with the other case: "If unspecified, the maximum number of results is set by the service provider."

`count` is an upper limit on one page and not a promise of its size. A service provider with a limit of its own may return 200 resources to a request for 500. It says so in the response, where `itemsPerPage` is the number of resources returned and `totalResults` is the number that matched. RFC 7644 Section 3.4.2 says of `totalResults`: "The value may be larger than the number of resources returned, such as when returning a single page (see Section 3.4.2.4) of results where multiple pages are available." A client works out the next `startIndex` from what it received, not from what it asked for.

## Why it exists

The section gives the purpose of pagination: parameters used together to ""page through" large numbers of resources so as not to overwhelm the client or service provider". A client chooses `count` to fit its memory, its time limit or its batch size. A larger page defeats that choice. A smaller one costs only another request, which is why the rule binds in one direction and leaves the service provider free in the other.

## What non-compliance looks like

A client asks for `count=100`. The service provider raises the value to a fixed page size of 1000 and returns 1000 Users. The client, which adds 100 to `startIndex` for each request, asks next for `startIndex=101` and receives 900 of the same Users again. The mirror image is a client that reads a short page as the end of the list. It asked for 500, received 200, and never fetches the rest.

## How ProtocolSoup tests it

`run` in `query.go` takes the page size from `count`. When `count` is absent or greater than 200 it uses 200, the limit `ServiceProviderConfig` publishes as `filter.maxResults`. It then cuts the matches at `startIndex` and that size, and reports the number of resources in the page as `itemsPerPage`.

`TestPagination` in `query_test.go` queries a filter that matches three Users. Four of its cases send `count=1` with different values of `startIndex` or with an unknown parameter. Each asserts exactly one resource, `itemsPerPage` 1 and `totalResults` 3. The cases with `count=0` and `count=-3` assert no resources. `TestPageHoldsNoMoreThanMaxResults` covers the service provider's own limit. It creates 205 Users and queries for them with `count=500` and with no `count`. Each response holds 200 resources, with `itemsPerPage` 200 and `totalResults` 205. A query with `startIndex=201` returns the other five, and `ServiceProviderConfig` publishes `filter.maxResults` as 200.

The captured passing exchange is `no-more-than-count`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created two Users and queries for them with `count=1`. The response holds one resource, with `totalResults` 2. The token request and the requests that create and delete the Users are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider returns, and no request a client sends is refused under it.
