---
id: scimp-016
name: A query response carries totalResults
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
  totalResults The total number of results returned by the list or query
  operation. The value may be larger than the number of resources returned,
  such as when returning a single page (see Section 3.4.2.4) of results where
  multiple pages are available. REQUIRED.
summary: A SCIM query response always carries totalResults, the number of resources that match the query and not the number on the page.
aliases:
  - totalResults
  - total number of results
  - SCIM paging count
  - number of matches
---
## What this requires

RFC 7644 Section 3.4.2 defines `totalResults` for a query response: "The total number of results returned by the list or query operation. The value may be larger than the number of resources returned, such as when returning a single page (see Section 3.4.2.4) of results where multiple pages are available. REQUIRED."

So every query response has it, whether or not the client asked for a page. It counts what the query matched. `itemsPerPage` counts what this response holds. Table 7 says it again for paging: "Non-negative integer. Specifies the total number of results matching the client query, e.g., 1000." A client can ask for the number alone with `count=0`. Table 6: "A value of "0" indicates that no resource results are to be returned except for "totalResults"."

## Why it exists

A service provider may return fewer resources than a client asked for, and it sets the size of a page itself when the client names none. The length of `Resources` therefore says nothing about whether more are waiting. `totalResults` does. A client compares it with what it has received so far and knows whether to send another request. It is also how a client learns that nothing matched: a value of 0 is an answer, where a missing attribute is only a gap.

## What non-compliance looks like

A service provider holds 450 Users, returns the first 200, and sets `totalResults` to 200, the size of the page. The client concludes that it has everything and stops. In a reconciliation, the 250 Users it never saw look like accounts that no longer exist, and the client may create them again or drop them from its records. If `totalResults` is left out, a client that decodes a missing number as 0 treats a full page as an empty result.

## How ProtocolSoup tests it

`run` in `query.go` applies the filter first and takes the number of matching resources as the total. Only then does it cut out the page. The `ListResponse` type in `resources.go` always writes `totalResults`, also when it is 0.

`TestPagination` queries with a filter that matches three Users and varies the page seven ways: a page of one starting at the second result, a `startIndex` of 0 and of -5, a `count` of 0 and of -3, a `startIndex` of 50, which is past the end, and a page of one with an unknown parameter. The pages hold one User or none. The test asserts 200 and a `totalResults` of 3 for all seven.

The captured passing exchange is `total-results`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the Users it created, two of them, and asks for one a page. The response carries `totalResults`, which counts both. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
