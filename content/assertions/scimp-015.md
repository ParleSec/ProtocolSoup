---
id: scimp-015
name: A query response is identified by the ListResponse URI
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
    sections: ["3.4.2"]
assertion_text: >-
  Responses MUST be identified using the following URI:
  "urn:ietf:params:scim:api:messages:2.0:ListResponse".
summary: Every SCIM query response carries the ListResponse message URI in its schemas attribute.
aliases:
  - ListResponse
  - urn:ietf:params:scim:api:messages:2.0:ListResponse
  - schemas of a query response
  - SCIM list response
---
## What this requires

RFC 7644 Section 3.4.2: "Responses MUST be identified using the following URI: "urn:ietf:params:scim:api:messages:2.0:ListResponse"."

The URI goes in the `schemas` attribute of the response, as the examples in the section show. A query response is a message and not a resource, and Section 3.1 has every message name itself that way. The URI identifies the envelope that holds `totalResults`, `Resources`, `startIndex` and `itemsPerPage`. Each resource inside `Resources` has a `schemas` of its own, with the URIs of its resource schemas. The rule holds for a query with one result and for a query with none.

## Why it exists

A SCIM endpoint can answer with a resource, a list or an error, all as JSON objects under the same media type. `schemas` is what tells them apart. A client that finds the ListResponse URI knows to look for `Resources`, and one that finds the Error URI knows to read `status` and `detail`. Without the identifier it has to infer the kind of message from which attributes are present. That inference breaks on an empty result, where `Resources` need not be there at all.

## What non-compliance looks like

A service provider answers `GET /Users` with a bare JSON array of Users. A client that decodes the ListResponse message fails before it reads the first User. Another service provider sends the right attributes with a `schemas` of `urn:ietf:params:scim:schemas:core:2.0:User`, the URI of what is in the list. A client that chooses its decoder by `schemas` reads the envelope as one User, finds no `userName`, and reports a broken account. A third service provider returns the User itself when a filter matches exactly one, so the same client code works for two matches and fails for one.

## How ProtocolSoup tests it

`run` in `query.go` builds each query response as a `ListResponse` whose `schemas` holds one value, the constant `SchemaURNListResponse` from `resources.go`. `answerQuery` in `handlers.go` writes it for a GET query and for a POST to `/.search` alike.

`TestPagination` sends seven paged queries and reads each response as a list message, checking the resources, `totalResults`, `startIndex` and `itemsPerPage`, but it does not look at `schemas`. The assertion on the URI is in `TestFilterOperators`, in the same file. For each of its filters, including five that match nothing, it asserts that `schemas` has exactly one value and that the value is the ListResponse URI.

The captured passing exchange is `list-response-uri`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the User it created. The `schemas` of the response holds the ListResponse URI and nothing else. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
