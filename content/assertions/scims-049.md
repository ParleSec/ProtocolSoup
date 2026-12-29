---
id: scims-049
name: ServiceProviderConfig gives the filter options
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
    sections: ["5"]
assertion_text: >-
  filter A complex type that specifies FILTER options. REQUIRED. See Section
  3.4.2.2 of [RFC7644]. supported A Boolean value specifying whether or not
  the operation is supported. REQUIRED. maxResults An integer value specifying
  the maximum number of resources returned in a response. REQUIRED.
summary: ServiceProviderConfig says whether filters are supported and gives maxResults, the most resources one response returns.
aliases:
  - filter.maxResults
  - filter.supported
  - SCIM page size
  - itemsPerPage limit
---
## What this requires

RFC 7643 Section 5 defines the attribute and its two sub-attributes: "filter A complex type that specifies FILTER options. REQUIRED. See Section 3.4.2.2 of [RFC7644]. supported A Boolean value specifying whether or not the operation is supported. REQUIRED. maxResults An integer value specifying the maximum number of resources returned in a response. REQUIRED."

`supported` answers whether a client can send a `filter` parameter at all. RFC 7644 Section 3.4.2.2 makes the feature a choice: "Filtering is an OPTIONAL parameter for SCIM service providers." `maxResults` is an integer and the ceiling for one response. A client may ask for more with `count`. Table 6 of RFC 7644 lets the service provider return fewer results than `count` asks for, so a smaller page is not an error.

## Why it exists

A client that reads a whole directory has to page through it, and it needs to know how large a page can be. If it does not, it cannot tell a short page that ends the list from a short page the service provider cut. The Boolean matters for a different reason. Many clients look for an existing User with a filter on `userName` before they create one. RFC 7644 Section 3.4.2.2 points them to this attribute: "Clients MAY discover service provider filter capabilities by looking at the "filter" attribute of the "ServiceProviderConfig" endpoint (see Section 4)."

## What non-compliance looks like

A service provider returns at most 100 resources in a response and publishes a `maxResults` of 1000. A client asks for `count=1000`, trusts the number and moves `startIndex` on by 1000 for the next page. It skips 900 resources, and a synchronization job may take the Users it never saw for deleted ones. If `filter` is missing from the configuration, a client may instead retrieve every User to find one.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` publishes `filter.supported` as `true` and `maxResults` as 200. The ceiling is applied in `run` in `query.go`. When a query has no `count`, or a `count` above the constant `maxResults`, the page holds at most 200 resources, and `itemsPerPage` gives the number returned.

`TestServiceProviderConfigAttributes` retrieves the configuration, asserts that `filter.supported` is a Boolean, and asserts that the published `maxResults` equals the constant `run` uses. `TestPagination` queries three Users with a filter and checks the paging itself. With `startIndex=2` and `count=1` it gets the second User alone. A `startIndex` of 0 or -5 is read as 1. A `count` of 0 or -3 returns no resources, and a `startIndex` past the end returns none either. Every response has a `totalResults` of 3 and the matching `itemsPerPage`. A `count` of `abc` is answered 400. `TestPageHoldsNoMoreThanMaxResults` reaches the ceiling. It creates 205 Users and queries them with a `count` of 500 and with no `count`. Both responses hold 200 resources, with an `itemsPerPage` of 200 and a `totalResults` of 205. A `startIndex` of 201 returns the other five. The test also asserts that the published `filter.maxResults` is the same 200.

The captured passing exchange is `filter-options`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has a `filter` attribute with a Boolean `supported` and the integer `maxResults`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
