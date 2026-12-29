---
id: scimp-102
name: Errors are returned in a JSON body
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
    sections: ["3.12"]
assertion_text: >-
  In addition to returning an HTTP response code, implementers MUST return the
  errors in the body of the response in a JSON format, using the attributes
  described below.
summary: A SCIM error response carries a JSON body with the Error schema URI, a status and, optionally, a scimType and a detail, as well as the HTTP status code.
aliases:
  - SCIM error response
  - urn:ietf:params:scim:api:messages:2.0:Error
  - scimType and detail
  - error body format
---
## What this requires

RFC 7644 Section 3.12: "In addition to returning an HTTP response code, implementers MUST return the errors in the body of the response in a JSON format, using the attributes described below."

The body names its own type: "Error responses are identified using the following "schema" URI: "urn:ietf:params:scim:api:messages:2.0:Error"." Three attributes are defined. `status` is required and repeats the HTTP status code as a string. `scimType` is an optional error keyword from Table 9, and `detail` is an optional human-readable message. The rule covers every error the service provider returns, including the ones that never reach a resource handler: a missing access token, an unknown endpoint, a method the endpoint does not take.

## Why it exists

A status code alone is too coarse for a provisioning client to act on. A 400 may mean a filter that does not parse, a value of the wrong type or an attempt to change an immutable attribute, and each calls for a different correction. `scimType` separates them for the program and `detail` explains them to the person reading the log. A fixed JSON form lets a client read the errors of every service provider with one parser.

## What non-compliance looks like

A `POST /Users` with a `userName` already in use is answered 409 with an HTML error page, or with JSON in a shape of the framework's own such as an `error` member. The client looks for `scimType`, finds nothing, and reports an unexplained failure or retries a request that can never succeed. The gap is often at the edges: handlers return proper errors, while the router's default 404 or the authentication layer's 401 is plain text.

## How ProtocolSoup tests it

`WriteError` in `errors.go` writes the error responses: the `application/scim+json` media type, the status line, and a body with `schemas`, `scimType`, `detail` and `status`. In `handlers.go`, `handleNotFound` and `handleMethodNotAllowed` replace the router's defaults so that an unknown endpoint and a wrong method go through it too.

`TestUnknownEndpointsAnswerWithSCIMErrors` sends a GET to `/scim/v2/Widgets` and to `/scim/v2/Me`, and a POST to the URI of a User. It asserts 404, 501 and 405, and in each case a JSON body whose `status` matches. For the two GET requests it also asserts that `schemas` holds the Error URI alone and that there is a `detail`. `TestRequestWithoutCredentialsIsChallengedWithBearer` sends `GET /scim/v2/Users` with no `Authorization` header, and again with the Basic scheme. It asserts 401, the `application/scim+json` content type, a JSON body whose `status` is the string `401`, and no `scimType`.

The captured failing exchange is `error-in-a-json-body`. The conformance client, with an access token for the seeded SCIM client, sends a GET for a User that does not exist. The body of the 404 response is a JSON object that names the Error URI in `schemas` and carries a `status` and a `detail`. The token request is not recorded. There is no captured passing exchange: the requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal.
