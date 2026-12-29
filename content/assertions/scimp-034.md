---
id: scimp-034
name: Sorting follows the attribute's type and case sensitivity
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2.3"]
assertion_text: >-
  "sortOrder" MUST sort according to the attribute type; i.e., for
  case-insensitive attributes, sort the result using case-insensitive Unicode
  alphabetic sort order with no specific locale implied, and for case-exact
  attribute types, sort the result using case-sensitive Unicode alphabetic
  sort order.
summary: A SCIM sort compares values by the attribute's type, and compares strings with or without regard to case as caseExact says.
aliases:
  - case-insensitive sort
  - sortOrder
  - caseExact sort
  - Unicode alphabetic sort order
---
## What this requires

RFC 7644 Section 3.4.2.3: ""sortOrder" MUST sort according to the attribute type; i.e., for case-insensitive attributes, sort the result using case-insensitive Unicode alphabetic sort order with no specific locale implied, and for case-exact attribute types, sort the result using case-sensitive Unicode alphabetic sort order."

The sentence before it says which strings are which: "String type attributes are case insensitive by default, unless the attribute type is defined as a case-exact string." For `userName`, `displayName` or `title`, `alpha` comes before `Bravo`, whatever the case of the first letter. For a case-exact attribute such as `externalId`, case takes part in the order. No locale is implied, so the service provider does not apply the collation rules of one language. Sorting by type also means that a dateTime is sorted as a point in time and a number as a number.

## Why it exists

A byte-for-byte sort places every upper-case ASCII letter before every lower-case one. Applied to `userName`, it would put `Zhou` before `baker`, although the attribute's definition says that case carries no meaning. A sort by the server's locale has the opposite fault: two deployments of the same software return different orders. The rule ties the order to the published schema, which the client can read.

## What non-compliance looks like

A client sends `GET /Users?sortBy=userName` and receives `Adams`, `Zhou`, `baker`. It merges this list with its own, which is sorted without regard to case. At `Zhou` the merge concludes that `baker` is missing from the service provider, and it sends a POST for a User that exists. A service provider that sorts dateTime values as text makes a similar mistake when two values carry different UTC offsets.

## How ProtocolSoup tests it

`compareSortValues` in `query.go` chooses the comparison from the attribute's definition. Booleans, numbers and dateTimes are each compared as their own type. Strings go through `prepared` in `filter.go`, the function a filter comparison uses: it applies Unicode case folding when the attribute is not case exact, and brings every string to Unicode Normalization Form C. They are then compared by code point with no locale, so case takes part in the order of a case-exact string alone.

`TestSorting` in `query_test.go` covers the case-insensitive rule with `displayName`. The values are `Alpha`, `bravo` and `Charlie`, and the order returned is just that, where a code point order would put `bravo` last. `userName` has the same property with `Q.Bravo@example.com`, and `name.givenName` with `amy` before `Zed`. A sort by `meta.created` in descending order covers a dateTime. `TestSortingFollowsCaseExact` covers the case-exact rule. It creates three Users whose `externalId` values are `b`, `B` and `a`, and `sortBy=externalId` returns them in the order `B`, `a`, `b`. Their `displayName` values begin with the same letters, and `sortBy=displayName` puts the one with `a` first.

The captured passing exchange is `case-insensitive-sort`. The conformance client, with an access token for the seeded SCIM client, created two Users with the titles alpha and Bravo. `title` is case insensitive, and a query with `sortBy=title` lists alpha before Bravo, where an order by code point would put the upper-case B first. The token request and the requests that create and delete the Users are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider returns, and no request a client sends is refused under it.
