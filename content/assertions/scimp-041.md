---
id: scimp-041
name: A POST query is identified by the SearchRequest URI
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
  Query requests MUST be identified using the following URI:
  "urn:ietf:params:scim:api:messages:2.0:SearchRequest".
summary: The body of a SCIM POST query names the SearchRequest URI in its schemas attribute.
aliases:
  - "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
  - SearchRequest
  - schemas of a POST query
  - /.search body
---
## What this requires

RFC 7644 Section 3.4.3: "Query requests MUST be identified using the following URI: "urn:ietf:params:scim:api:messages:2.0:SearchRequest"."

The URI goes in the `schemas` attribute of the JSON body, as the RFC's Figure 4 shows. SCIM messages identify themselves in the same way as SCIM resources: a list response, a PATCH request and an error each have a URI of their own. A client includes the `SearchRequest` URI in every POST to a path that ends in `/.search`. A body that names another schema, or none, is not a query request. Table 9 has a `scimType` for a body of the wrong kind, `invalidSyntax`: "The request body message structure was invalid or did not conform to the request schema." Its applicability column lists the POST search of Section 3.4.3.

## Why it exists

The URI says how the rest of the body is to be read. `attributes`, `filter` and `count` mean something in a `SearchRequest` and nothing in a User. If the identifier were optional, a client that posted a User to the search path by mistake would send a body with no query parameters in it. The service provider would run an unfiltered query and return its first page of resources. Because the URI is required, the mistake is an error at once.

## What non-compliance looks like

A client posts `{"filter":"userName eq \"bjensen\""}` to `/Users/.search` with no `schemas`. One service provider accepts it. The client's author takes that as correct, and the same request fails against a service provider that checks. A service provider that ignores `schemas` answers 200 with every User when it is sent the core User schema and a User's attributes.

## How ProtocolSoup tests it

`queryFromSearchRequest` in `query.go` passes the body's `schemas` to `checkSchemas` before it interprets any query parameter. The only value accepted is the `SearchRequest` URI. A missing or empty `schemas` is answered 400 `invalidValue`, and any other URI is answered 400 `invalidSyntax`.

`TestQueryEndpoints` in `query_test.go` posts a body with the `SearchRequest` URI to `/.search`, `/Users/.search` and `/Groups/.search`, and asserts 200 and the resources each one returns. It then posts two bodies with the filter `userName pr` to `/.search`, one with no `schemas` and one that names the core User schema. It asserts status 400 for both. It sends the body with the core User schema to all three paths as well, and asserts 400 with the `scimType` `invalidSyntax` at each.

The captured passing exchange is `search-request-uri`. The conformance client, with an access token for the seeded SCIM client, sends a POST to `/.search` at the Base URI whose body names the `SearchRequest` URI in `schemas` and asks for the User it created. The service provider answers 200 with the User. The requests that create and delete the User are not recorded. The captured failing exchange is `search-with-another-schema`. The client sends a POST to `/Users/.search` whose `schemas` names the core User schema, and the service provider answers 400. In both, the token request is not recorded and the access token is revoked afterwards.
