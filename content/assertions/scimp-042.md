---
id: scimp-042
name: The filter of a POST query is a valid filter expression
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
    sections: ["3.4.3"]
assertion_text: >-
  filter The filter string used to request a subset of resources. The filter
  string MUST be a valid filter (Section 3.4.2.2) expression. OPTIONAL.
summary: The filter in the body of a POST query follows the same grammar as the filter URL parameter and is refused with invalidFilter when it does not.
aliases:
  - filter in a SearchRequest
  - invalidFilter
  - /.search filter
  - POST query with a filter
---
## What this requires

RFC 7644 Section 3.4.3 lists the attributes of a query request. It defines `filter` in these words: "The filter string used to request a subset of resources. The filter string MUST be a valid filter (Section 3.4.2.2) expression. OPTIONAL."

A client may leave `filter` out. When it is there, it is the same language as the `filter` URL parameter, with the same grammar, operators and precedence. Only the encoding differs. In a URL the filter is percent-encoded, and in the body it is a JSON string, so the double quotes around a value are escaped: Figure 4 of the RFC writes `"displayName sw \"smith\""`. An invalid filter gets the same answer in either place. Table 9 defines `invalidFilter` for when "The specified filter syntax was invalid (does not comply with Figure 1), or the specified attribute and filter comparison combination is not supported." Its applicability column lists the GET query of Section 3.4.2 and the POST search of Section 3.4.3.

## Why it exists

POST is an alternative transport for a query, and a client may move from GET to POST to keep a filter out of request URIs. That move is safe only if the filter means the same thing in both. A second dialect in the body, or a second and looser parser, would let one filter select different resources according to how it was sent.

## What non-compliance looks like

A client posts a `SearchRequest` whose `filter` has a misspelt operator. The service provider's body parser cannot read it, treats the attribute as absent, and answers 200 with an unfiltered first page. The client processes those resources as matches. Another service provider expects the body's `filter` to be percent-encoded as in a URL, and refuses a correctly escaped JSON string.

## How ProtocolSoup tests it

`queryFromSearchRequest` in `query.go` reads `filter` from the body and hands it to `newQuery`, which also serves GET queries. `newQuery` calls `ParseFilter` in `filter.go` and turns a parse error into 400 `invalidFilter`. An absent `filter` is allowed. An empty string is refused, because it holds no expression.

`TestQueryEndpoints` in `query_test.go` posts the filter `displayName sw "Query" or userName sw "q.char"` to `/.search`, `/Users/.search` and `/Groups/.search`. It asserts 200 and the expected resources: a Group and a User at the Base URI, the User alone and the Group alone at the other two. It then posts the filter `userName regex 1` to the same three paths and asserts 400 with the `scimType` `invalidFilter` at each.

The captured passing exchange is `search-with-a-valid-filter`. The conformance client, with an access token for the seeded SCIM client, sends a POST to `/Users/.search` whose filter is a valid filter expression for the User it created. The service provider answers 200 with the User. The requests that create and delete the User are not recorded. The captured failing exchange is `search-with-an-invalid-filter`. The client sends a POST to `/Users/.search` whose filter uses `regex`, which is no filter operator, and the service provider answers 400 with the `scimType` `invalidFilter`. In both, the token request is not recorded and the access token is revoked afterwards.
