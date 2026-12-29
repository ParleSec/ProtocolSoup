---
id: scimp-040
name: A POST to /.search is a query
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
    sections: ["3.4.3"]
assertion_text: >-
  The inclusion of "/.search" on the end of a valid SCIM endpoint SHALL be
  used to indicate that the HTTP POST verb is intended to be a query
  operation.
summary: A POST to a SCIM endpoint that ends in /.search is a query whose parameters are in the body, and it creates nothing.
aliases:
  - /.search
  - POST query
  - SearchRequest
  - SCIM query in a request body
---
## What this requires

RFC 7644 Section 3.4.3: "The inclusion of "/.search" on the end of a valid SCIM endpoint SHALL be used to indicate that the HTTP POST verb is intended to be a query operation."

A POST to `/Users` creates a User. A POST to `/Users/.search` looks for Users, and the path is what tells the two apart. The parameters that a GET carries in the URL move into the JSON body: "The body of the POST request MAY include any of the parameters defined in Section 3.4.2." The answer is the same as for a GET: "After receiving an HTTP POST request, a response is returned as specified in Section 3.4.2." That is a `ListResponse` with status 200, not 201 with a `Location` for a new resource. The endpoint in front of the suffix sets the scope of the query. `/Groups/.search` covers Groups, and `/.search` at the Base URI covers every resource type.

## Why it exists

The section states the use: "Clients MAY execute queries without passing parameters on the URL by using the HTTP POST verb combined with the "/.search" path extension." A request URI is written to server logs and proxies, and a filter can carry personal data. Section 7.5.2 therefore says of filters with restricted information that "clients SHOULD query using HTTP POST". POST to `/Users` already means create, so the suffix is needed to keep a search from being taken for a new resource.

## What non-compliance looks like

A service provider has no route for `/Users/.search` and answers 404 or 405. A client that moved its filter out of the URL for privacy has to put it back. In another, the router takes `.search` for a User's `id` and answers as it would for a POST to that resource. A third treats the request as a creation, finds no `userName` in the body, and answers 400 `invalidValue`.

## How ProtocolSoup tests it

`plugin.go` routes POST to `/Users/.search`, `/Groups/.search` and `/.search` to `handleSearch` in `handlers.go`. That handler reads the body with `queryFromSearchRequest` from `query.go` and passes it to `answerQuery`, which also answers GET queries. Neither step creates a resource. `requiredScope` in `auth.go` asks for `scim.read`, as it does for a GET.

`TestQueryEndpoints` in `query_test.go` posts one `SearchRequest` to all three paths. Its filter matches one User and one Group. `/.search` returns both, `/Users/.search` returns the User alone, and `/Groups/.search` returns the Group alone, each with status 200. The test also queries the Base URI with GET.

The captured passing exchange is `post-to-search`. The conformance client, with an access token for the seeded SCIM client, sends a POST to `/Users/.search` whose body is a query for the User it created. The service provider treats the POST as a query: it answers 200 with a `ListResponse` that holds the User, and creates nothing. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says how the service provider treats a request, and no request a client sends is refused under it.
