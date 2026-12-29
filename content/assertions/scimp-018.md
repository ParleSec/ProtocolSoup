---
id: scimp-018
name: A page of results carries startIndex and itemsPerPage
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2"]
assertion_text: >-
  startIndex The 1-based index of the first result in the current set of list
  results. REQUIRED when partial results are returned due to pagination.
  itemsPerPage The number of resources returned in a list response page.
  REQUIRED when partial results are returned due to pagination.
summary: A SCIM response that holds one page of the results says where the page starts, in startIndex, and how many resources it holds, in itemsPerPage.
aliases:
  - startIndex
  - itemsPerPage
  - SCIM pagination
  - 1-based index
  - count parameter
---
## What this requires

RFC 7644 Section 3.4.2 defines two attributes for a partial result. `startIndex` is "The 1-based index of the first result in the current set of list results. REQUIRED when partial results are returned due to pagination." `itemsPerPage` is "The number of resources returned in a list response page. REQUIRED when partial results are returned due to pagination."

The request parameters have similar names and different roles. A client asks with `startIndex` and `count`, and the service provider answers with `startIndex` and `itemsPerPage`. The first result has the index 1, not 0, and Table 6 says of the parameter: "A value less than 1 SHALL be interpreted as 1." `itemsPerPage` is what the page holds and can be less than `count`, since the service provider "MUST NOT return more results than specified, although it MAY return fewer results."

## Why it exists

The client cannot assume that it got the page it asked for. The service provider may cap the size, correct the index, or page a response that the client did not ask to have paged. The two attributes state what was delivered, so the client can work out the next request: `startIndex` plus `itemsPerPage`, for as long as `totalResults` has not been reached. Section 3.4.2.4 shows that step for a first page of ten: "Given the example above, to continue paging, set the startIndex to 11 and re-fetch, i.e., /Users?startIndex=11&count=10."

## What non-compliance looks like

A client asks for 500 Users a page. The service provider caps the page at 200 and says nothing about it: no `itemsPerPage`, no `startIndex`. The client adds 500 to its index and asks for the page that starts at 501, so results 201 to 500 are never read. Another service provider counts from 0. A client that follows the RFC and asks for `startIndex=1` gets the second result first, and the User at the head of the list is missing from every run.

## How ProtocolSoup tests it

`newQuery` in `query.go` turns a `startIndex` below 1 into 1 and a negative `count` into 0. `run` cuts the page, at no more than 200 resources, and sets `startIndex` to the index it used and `itemsPerPage` to the number of resources on the page. The `ListResponse` type in `resources.go` writes both in every query response, partial or not.

`TestPagination` queries with a filter that matches three Users and checks both attributes for seven requests. `startIndex=2&count=1` gives 2 and 1, and the page holds the second User. A `startIndex` of 0 or -5 with `count=1` gives 1 and 1. A `count` of 0 or -3 gives 1 and 0. A `startIndex` of 50 gives 50 and 0. A page of one with an unknown parameter gives 1 and 1. The test also asserts 400 for `count=abc`.

The captured passing exchange is `page-position`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the Users it created, two of them, and asks for the second with `startIndex=2` and `count=1`. The response is a part of the results, and it carries `startIndex` 2 and `itemsPerPage` 1. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
