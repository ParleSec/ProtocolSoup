---
id: scimp-033
name: sortOrder defaults to ascending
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
    sections: ["3.4.2.3"]
assertion_text: >-
  If a value for "sortBy" is provided and no "sortOrder" is specified,
  "sortOrder" SHALL default to ascending.
summary: A SCIM query with sortBy and no sortOrder returns its results in ascending order.
aliases:
  - sortOrder
  - default sort order
  - ascending
  - sortBy without sortOrder
---
## What this requires

RFC 7644 Section 3.4.2.3: "If a value for "sortBy" is provided and no "sortOrder" is specified, "sortOrder" SHALL default to ascending." The sentence before it closes the set of values: "Allowed values are "ascending" and "descending"."

A service provider that receives `sortBy=userName` and no `sortOrder` returns the same order as for `sortOrder=ascending`. The default also settles where resources without the attribute go: "they are ordered last if ascending and first if descending." With the default, they come last. A `sortOrder` sent without `sortBy` is not covered by this sentence, since there is no attribute to order by.

## Why it exists

`sortOrder` is optional, so many requests leave it out. Without a stated default the client could not know which end of the list it was reading, and the direction would differ between service providers. With pagination that matters more: the first page would hold the start of the list from one service provider and the end of it from another.

## What non-compliance looks like

A client sends `GET /Users?sortBy=meta.lastModified&count=100` and expects the oldest changes first. The service provider treats dates as a special case and sorts newest first when no order is given. The client takes the last `meta.lastModified` value on the page as the point it has reached and asks next for anything later. It reads the same Users again, and the older changes on the following pages are never processed. Another service provider answers 400 because `sortOrder` is missing, though the RFC makes it optional.

## How ProtocolSoup tests it

`newQuery` in `query.go` treats an absent `sortOrder` in the same way as `ascending`. Only `descending` reverses the order, and any other value is answered 400 `invalidValue`. `sort` in the same file then orders the resources and puts those with no value last, unless the order is descending.

`TestSorting` in `query_test.go` queries for three Users with `sortBy=userName` and no `sortOrder`, and asserts 200 and the order `q.alpha@example.com`, `Q.Bravo@example.com`, `q.charlie@example.com`. The same query with `sortOrder=descending` returns the reverse. With `sortBy=name.givenName` and no `sortOrder`, the User without a name comes last. The test also sends `sortOrder=sideways` and asserts 400.

The captured passing exchange is `ascending-by-default`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created two Users. It queries for them with `sortBy=userName` and no `sortOrder`, and the response lists them in ascending order of `userName`. The token request and the requests that create and delete the Users are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider returns, and no request a client sends is refused under it.
