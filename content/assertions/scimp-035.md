---
id: scimp-035
name: A startIndex below 1 is read as 1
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2.4"]
assertion_text: >-
  A value less than 1 SHALL be interpreted as 1.
summary: A startIndex of 0 or a negative startIndex is treated as 1, so the query returns results from the first one.
aliases:
  - startIndex
  - startIndex=0
  - SCIM pagination
  - 1-based index
---
## What this requires

Table 6 of RFC 7644 Section 3.4.2.4 defines the pagination request parameters. The Description cell of `startIndex` reads: "The 1-based index of the first query result. A value less than 1 SHALL be interpreted as 1." The Default cell is 1.

`startIndex=0` and `startIndex=-5` are therefore not errors. The service provider answers them as it answers `startIndex=1`, with the page that begins at the first result. The response reports the index that was used. Table 7 defines the `startIndex` of the response as "The 1-based index of the first result in the current set of query results, e.g., 1." A 1-based index is never 0, so the response to `startIndex=0` carries 1.

## Why it exists

Many programming interfaces count from 0, and a client's first request is likely to carry the wrong base at some point. The rule makes that request safe and gives it one meaning. Without it, one service provider would refuse the request, another would pass the value to a database offset and fail on a negative number, and a third would return a page that starts one place too early and is one result short.

## What non-compliance looks like

A service provider computes its offset as `startIndex` minus 1 and does not check the value. For `startIndex=0&count=10` it asks its store for ten rows from position -1. It answers 500, or returns nine Users and reports `startIndex` 0. A client that adds `itemsPerPage` to the reported `startIndex` to find its next page then asks for `startIndex=9` and reads the ninth User twice. Another service provider answers 400 `invalidValue`, though the RFC says how the value is to be read.

## How ProtocolSoup tests it

`newQuery` in `query.go` starts from a `startIndex` of 1 and replaces it only with a value greater than 1. The adjusted value goes into the response, so a client sees which index was applied. A value that is not an integer is a different case, and is answered 400 `invalidValue`.

`TestPagination` in `query_test.go` queries three Users sorted by `userName` with `count=1`, once with `startIndex=0` and once with `startIndex=-5`. For both it asserts 200, the first User in the order, `startIndex` 1, `itemsPerPage` 1 and `totalResults` 3. The case with `startIndex=2` returns the second User and reports `startIndex` 2, which shows that the parameter is applied when it is in range.

The captured passing exchange is `start-index-below-one`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the User it created with `startIndex=0`. The service provider reads the value as 1: the response carries `startIndex` 1 and the User. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says how the service provider reads a value, and no request a client sends is refused under it.
