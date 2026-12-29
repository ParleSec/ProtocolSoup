---
id: scimp-022
name: Only resources that match the filter are returned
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
    sections: ["3.4.2.2"]
assertion_text: >-
  When specified, only those resources matching the filter expression SHALL be
  returned.
summary: When a SCIM query has a filter, the response holds the resources that match it and no others.
aliases:
  - filter parameter
  - SCIM filter
  - matching resources
  - ignored filter
---
## What this requires

RFC 7644 Section 3.4.2.2: "When specified, only those resources matching the filter expression SHALL be returned."

Filtering itself is optional: "Filtering is an OPTIONAL parameter for SCIM service providers." A service provider says whether it supports it in the `filter` attribute of `ServiceProviderConfig`. Once it processes a filter, it has to apply all of it. If it cannot, it refuses the query, as the section says of an operator it does not know: "Providers MUST decline to filter results if the specified filter operation is not recognized and return an HTTP 400 error with a "scimType" error of "invalidFilter" and an appropriate human-readable response as per Section 3.12." Returning unfiltered results with 200 is not among the choices.

## Why it exists

A client that sends a filter acts on what comes back without checking it again. It asks for the User with a given `userName`, takes the first resource in the list, and sends a PATCH or a DELETE to it. The client has asked a question about identity, and a resource that does not match is a wrong answer to it. A list that is too long also gives the client data about people it did not ask for. An error would stop the client. A 200 with resources that do not match looks like success.

## What non-compliance looks like

A client sends `GET /Users` with the filter `userName eq "bjensen"`. The service provider does not evaluate filters on that endpoint, ignores the parameter, and answers 200 with all its Users. The client takes the first one as `bjensen` and disables that person's account. In a narrower case, the service provider applies the first half of `title eq "Engineer" and active eq false` and drops the second, and a clean-up job that was meant for inactive engineers deletes the active ones as well.

## How ProtocolSoup tests it

`run` in `query.go` passes each resource to `matchResource` in `filter.go` and keeps only those for which the whole filter is true. Sorting, counting and paging happen afterwards, on what was kept. A filter that cannot be parsed, or that compares an attribute in a way its type does not support, ends the query with 400 `invalidFilter`.

`TestFilterOperators` creates three Users beside the demo Users the store already holds, and sends 37 filters to `/Users`. They cover the operators `eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `lt` and `le`, the logical operators and grouping, value filters, multi-valued and extension attributes, and dates. For each, the test asserts 200, that the `userName` values returned are exactly the expected ones, and that `totalResults` is their number. One User too many fails the test, as does one too few.

The captured passing exchange is `only-matching-resources`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created two Users, one with the `title` `alpha` and one with the `title` `bravo`. It queries for the `title` `bravo`, and the response holds that User only. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
