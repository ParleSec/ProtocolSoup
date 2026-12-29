---
id: scimp-020
name: A query at the Base URI covers every resource type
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
    sections: ["3.4.2.1"]
assertion_text: >-
  A query against a server root indicates that all resources within the server
  SHALL be included, subject to filtering.
summary: A query sent to the SCIM Base URI searches the resources of every type, Users and Groups together, and the filter narrows them.
aliases:
  - server root query
  - query at the Base URI
  - /.search
  - meta.resourceType filter
---
## What this requires

RFC 7644 Section 3.4.2.1: "A query against a server root indicates that all resources within the server SHALL be included, subject to filtering."

The server root is the Base URI, the part of the path before `/Users` or `/Groups`. A query there runs over the resources of every type, where a query to `/Users` runs over Users only. The client narrows the result with a filter: "A filter expression using "meta.resourceType" MAY be used to restrict results to one or more specific resource types (to exclude others)." Including everything does not mean returning everything in one response. Pagination applies, and a service provider that finds the result too large has an answer of its own, a 400 with the `scimType` `tooMany`.

## Why it exists

A client does not always know the type of what it is looking for. It may hold an `externalId`, or an `id` from a log, and want whatever resource has it. With one query to the root it gets the answer. Without such a query it has to find every resource type and ask each endpoint in turn, and it misses a type it did not know about. The rule matters for trust in an empty answer too. If the root covered only some types and did not say so, zero results would not mean that the resource does not exist.

## What non-compliance looks like

A service provider treats the Base URI as another name for `/Users`. A client sends a query there for a `displayName` that only a Group has, and is answered 200 with a `totalResults` of 0. It creates the Group, and now there are two. Another service provider answers 404 at the Base URI, because no handler is registered for the path, and the client has no way to tell this from a wrong address.

## How ProtocolSoup tests it

`RegisterRoutes` in `plugin.go` sends a GET at the Base URI to `handleQuery` and a POST to `/.search` to `handleSearch`, both with Users and Groups switched on. `queryItems` in `handlers.go` then loads every User and every Group, and `run` in `query.go` filters, sorts and pages them as one list, with at most 200 resources on a page.

`TestQueryEndpoints` creates three Users and a Group. It sends to `/scim/v2/.search` a filter that names the start of the Group's `displayName` or of one User's `userName`, and asserts that the response holds exactly the Group and that User. The same request to `/Users/.search` returns only the User, and to `/Groups/.search` only the Group. A GET of the Base URI with a filter on `meta.resourceType` and `displayName` is answered 200 with the Group alone.

The captured passing exchange is `query-at-the-base-uri`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created a User and a Group. It sends a query to the Base URI whose filter names the User's `userName` or the Group's `displayName`, and the response holds both resources. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
