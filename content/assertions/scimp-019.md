---
id: scimp-019
name: A query with no matches is answered with 200 and totalResults 0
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
    sections: ["3.4.2"]
assertion_text: >-
  A query that does not return any matches SHALL return success (HTTP status
  code 200) with "totalResults" set to a value of 0.
summary: A SCIM query that matches nothing succeeds, with HTTP status code 200 and a totalResults of 0.
aliases:
  - totalResults 0
  - empty query result
  - 404 for an empty query
  - no matches
---
## What this requires

RFC 7644 Section 3.4.2: "A query that does not return any matches SHALL return success (HTTP status code 200) with "totalResults" set to a value of 0."

The response is an ordinary ListResponse message. `Resources` may be absent, because Section 3.4.2 requires it only when `totalResults` is not zero. The rule is about a query, such as `GET /Users` with a `filter`. A GET for one resource by its `id` is another operation, and there a 404 is right: Table 8 gives that code when the "Specified resource (e.g., User) or endpoint does not exist."

## Why it exists

Looking for a User before creating it is the ordinary first step of provisioning. The client sends a filter on `userName` or `externalId`, and no match is the answer that lets it go on. If that answer came as an error, the client could not tell it from a wrong base URI or an endpoint that does not exist, which are also 404. It would have to choose between treating every 404 as an invitation to create, and stopping for every new User. With 200 and a count of 0, the service provider says that it understood the query, ran it, and found nothing.

## What non-compliance looks like

A client sends `GET /Users` with a filter for a `userName` that nobody has. The service provider answers 404 with an error message. The client reports that the SCIM endpoint is missing and provisions nobody. Another service provider answers 204 with no body, and the client fails when it decodes the empty response. A third answers 200 with a `Resources` of `[]` and no `totalResults`, so a client that requires the attribute refuses the message.

## How ProtocolSoup tests it

`run` in `query.go` does not treat an empty match as an error. It returns a ListResponse with a `totalResults` of 0 and an empty `Resources` array, and `answerQuery` in `handlers.go` writes it with the status 200.

`TestFilterOperators` runs 37 filters against `/Users`, and five of them match nothing: an `id` in the wrong case, a value filter that no single email satisfies, a `meta.lastModified` before 2020, and an equality and a presence filter on `shoeSize`, an attribute that is not defined. For each filter the test asserts 200, the expected Users, and a `totalResults` equal to their number, which is 0 for these five. `TestPagination` shows the neighbouring case. Its filter matches three Users, and a `count` of 0 or a `startIndex` past the end returns an empty page with 200 and a `totalResults` of 3. An empty page is not an empty result.

The captured passing exchange is `no-matches`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for a `userName` no User has. The service provider answers 200 with `totalResults` 0. The token request is not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
