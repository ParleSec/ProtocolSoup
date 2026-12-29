---
id: scimp-036
name: A negative count is read as 0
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
  A negative value SHALL be interpreted as "0".
summary: A negative count is treated as 0, so the response carries totalResults and no resources.
aliases:
  - count
  - count=-1
  - count=0
  - totalResults only
  - negative count
---
## What this requires

Table 6 of RFC 7644 Section 3.4.2.4 defines `count` as a non-negative integer. Its Description cell says what to do with a value below that range: "A negative value SHALL be interpreted as "0"." The next sentence gives the meaning of 0: "A value of "0" indicates that no resource results are to be returned except for "totalResults"."

A request with `count=-1` is therefore a valid query for the number of matches. The service provider evaluates the filter, answers 200, sets `totalResults` to the number of resources that matched, and returns none of them. It does not refuse the request, and it does not read the negative value as a request for everything.

## Why it exists

In many programming interfaces a limit of -1 means no limit. A client written with that habit would expect the whole directory, and a service provider with the same habit would send it. The RFC picks the reading that returns the least. The client still learns the size of the result, and a slip in its arithmetic cannot turn into an unbounded response.

## What non-compliance looks like

A client computes the page size as the number of results it still wants, goes one past the end, and sends `count=-1`. The service provider passes the value to its store, where a negative limit means no limit, and answers with every User. The client had finished, and it now processes the directory again. Another service provider answers 400 or 500, and the client reports a failed synchronisation that had in fact completed.

## How ProtocolSoup tests it

`newQuery` in `query.go` copies `count` from the request and sets it to 0 when it is negative. `run` then takes a page of no resources from the matches. The response has `totalResults`, `itemsPerPage` 0 and an empty `Resources` array. An absent `count` is held apart from a negative one, so a query without the parameter still gets a full page.

`TestPagination` in `query_test.go` sends `count=-3` with a filter that matches three Users. It asserts 200, no resources, `totalResults` 3, `startIndex` 1 and `itemsPerPage` 0, and that `Resources` is present. The same assertions are made for `count=0`, so the test shows that the two requests get the same answer. A `count` that is not an integer, `abc`, is answered 400.

The captured passing exchange is `negative-count`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the User it created with `count=-1`. The service provider reads the value as 0: the response carries `totalResults` 1 and no resource. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says how the service provider reads a value, and no request a client sends is refused under it.
