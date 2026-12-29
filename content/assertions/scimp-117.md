---
id: scimp-117
name: A GET filter on sensitive information is answered with 403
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["7.5.2"]
assertion_text: >-
  Servers that receive HTTP GET requests using filters that contain sensitive
  or confidential personal information SHOULD respond with HTTP status code
  403 to indicate that the operation is forbidden.
summary: A service provider answers a GET whose filter contains sensitive information with 403, and the client sends the query with POST instead.
aliases:
  - sensitive
  - password filter
  - /.search
  - 403 sensitive filter
  - personal information in URI
---
## What this requires

RFC 7644 Section 7.5.2: "Servers that receive HTTP GET requests using filters that contain sensitive or confidential personal information SHOULD respond with HTTP status code 403 to indicate that the operation is forbidden." The next sentence gives the error a name: "A "scimType" error code of "sensitive" may be returned to indicate that the request must be submitted using POST."

The service provider decides which attributes count as sensitive. The client's side of the rule is in the same section: "In these situations, to ensure maximum security and confidentiality, clients SHOULD query using HTTP POST (see Section 3.4.3)." A POST to a path that ends in `/.search` carries the filter in the body. One detail of the RFC's example is not to be copied: its status line is 403 and the `status` in its body is `404`, whereas Section 3.12 defines `status` as the HTTP status code.

ProtocolSoup refuses a GET filter that names the `password` attribute, with the `scimType` `sensitive`, and takes the same filter in a POST query.

## Why it exists

The filter of a GET is part of the URI. The section names the risk as "leakage in web browsers or server logs". By the time the service provider sees the request, the value may already be in a proxy's log. The refusal cannot undo that, but it stops the client from making a habit of it, and the `scimType` tells the client's author that the query itself is acceptable and only its place is wrong.

## What non-compliance looks like

A client sends `GET /Users?filter=` with a filter that compares `password`, and the service provider evaluates it and answers 200. The client works, so nobody looks again, and each query writes a password to every log on the path. A service provider that refuses with 400 `invalidFilter` is no better guide: the client's author looks for a syntax error that is not there.

## How ProtocolSoup tests it

`queryFromURL` in `query.go` parses the filter and calls `namesPassword`, which looks for the `password` attribute anywhere in the expression, inside `and`, `or`, `not` and value filters. When it finds one, `ErrSensitive` in `errors.go` gives the 403 with `sensitive`, and `answerQuery` in `handlers.go` writes it. `queryFromSearchRequest`, which reads a POST query, has no such check.

`TestFilterThatNamesThePasswordIsNotTakenInAURI` sends four filters with GET to `/scim/v2/Users` and to the Base URI: a plain comparison, a presence test in another case, one inside a `not`, and one with the schema URI. Each must get 403, `sensitive` and a `status` of `403`. Each sent with POST to `/scim/v2/Users/.search` must get 200. A GET filter on `userName` must still find its User.

The captured passing exchange is `sensitive-filter-in-a-post-query`. The conformance client sends a POST to `/Users/.search` whose filter names the `password` attribute, with a value made up for the capture. The filter is in the body, not in a URI, and the service provider answers 200. The captured failing exchange is `sensitive-filter-in-a-uri`. The client sends a GET to `/Users` whose filter names the `password` attribute, with a value made up for the capture, and the service provider answers 403 with the `scimType` `sensitive`. The token requests are not recorded.
