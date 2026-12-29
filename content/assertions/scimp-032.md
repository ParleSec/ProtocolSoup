---
id: scimp-032
name: sortBy names the attribute that orders the results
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
  sortBy The "sortBy" parameter specifies the attribute whose value SHALL be
  used to order the returned responses.
summary: The sortBy parameter names the attribute whose value orders the resources in a SCIM list response.
aliases:
  - sortBy
  - sort SCIM results
  - sortBy=name.givenName
  - order of a ListResponse
---
## What this requires

RFC 7644 Section 3.4.2.3 defines the parameter under the term `sortBy`: "The "sortBy" parameter specifies the attribute whose value SHALL be used to order the returned responses."

The definition goes on to say which value that is. For a singular attribute it is the attribute's value. For the others: "if it's a multi-valued attribute, resources are sorted by the value of the primary attribute (see Section 2.4 of [RFC7643]), if any, or else the first value in the list, if any." A complex attribute needs a path: "If the attribute is complex, the attribute name must be a path to a sub-attribute in standard attribute notation (Section 3.10), e.g., "sortBy=name.givenName"." Resources without the attribute keep a defined place: "they are ordered last if ascending and first if descending." Sorting as a whole is optional, and a client finds out whether it is offered from the `sort` attribute of `ServiceProviderConfig`.

## Why it exists

A page of results is a slice of an ordered list. Which resources fall on page two depends on the order, so the client and the service provider have to mean the same one. The rule also stops a service provider from accepting `sortBy` and returning its storage order. To the client, that response looks the same as a sorted one.

## What non-compliance looks like

A client sends `GET /Users?sortBy=title&count=50`. The service provider does not implement sorting, treats `sortBy` as an unknown parameter, and answers 200 in order of creation, while its `ServiceProviderConfig` says that sort is supported. The client reads titles until it passes the one it wants and stops, and the User it was looking for is on a later page. Another service provider sorts each page after it has cut the pages, so every page is in order and the whole is not.

## How ProtocolSoup tests it

`newQuery` in `query.go` parses `sortBy` as an attribute path and answers 400 `invalidValue` when it is not one. `sortValue` finds the value a resource is ordered by, including the primary value of a multi-valued attribute. `run` filters first, sorts what matched, and takes the page last.

`TestSorting` in `query_test.go` sorts three Users in eight ways and compares the whole order returned. It sorts by `userName`, by `displayName` and by the sub-attribute `name.givenName`. It sorts by `emails`, where one User has a primary value, one has a single value and one has none, and by the dateTime `meta.created`. It also sorts by `nickName`, which none of them has. For `name.givenName`, the User with no name comes last when ascending and first when descending. Each of the eight is answered 200.

The captured passing exchange is `sorted-by-an-attribute`. The conformance client, with an access token for the seeded SCIM client, created two Users, the first with the title bravo and the second with the title alpha. It queries for them with `sortBy=title`, and the response lists the second User before the first. The token request and the requests that create and delete the Users are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider returns, and no request a client sends is refused under it.
