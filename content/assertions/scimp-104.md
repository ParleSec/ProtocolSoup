---
id: scimp-104
name: Status codes are used as Table 8 describes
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
    sections: ["3.12"]
assertion_text: >-
  Implementers SHOULD handle the identified HTTP status codes as described
  below.
summary: A service provider uses the HTTP status codes of Table 8 for the conditions the table gives, such as 404 for a missing resource and 412 for a stale version.
aliases:
  - SCIM HTTP status codes
  - RFC 7644 Table 8
  - 412 Precondition Failed
  - 413 Payload Too Large
  - 409 Conflict
---
## What this requires

RFC 7644 Section 3.12: "Implementers SHOULD handle the identified HTTP status codes as described below." What follows is Table 8, SCIM HTTP Status Code Usage, which lists each code with the methods it applies to and a suggested explanation.

For a service provider the table is a mapping from condition to code. 400 is for a request that "is unparsable, syntactically incorrect, or violates schema." 401 is for an authorization header that "is invalid or missing." 403: "Operation is not permitted based on the supplied authorization." 404: "Specified resource (e.g., User) or endpoint does not exist." 412: "Failed to update. Resource has changed on the server." 501: "Service provider does not support the request operation, e.g., PATCH." 409 covers a refused duplicate or a version number that does not match, and 413 a bulk request over the published limits. The table also binds a client, which has to follow a 307 or 308 as described.

## Why it exists

A provisioning client runs unattended, and the status code is what its logic branches on. It creates the resource after a 404, gets a new token after a 401, retrieves the resource again after a 412, and stops and reports after a 403. If two service providers use different codes for one condition, the client needs a special case for each, or it does the wrong thing with one of them.

## What non-compliance looks like

A service provider answers a PUT carrying a stale `If-Match` with 400. The client takes its body to be malformed and gives up, when it should have retrieved the current version and tried again. Another answers an unknown User with 200 and an empty body, and the client records an account that is not there. A third answers a missing scope with 401, and the client keeps requesting tokens that will be refused in the same way.

## How ProtocolSoup tests it

`errors.go` has a constructor for most of these conditions, and `storeError` and `preconditionFailed` in `handlers.go` choose between 404, 409 and 412. `refuse` in `auth.go` writes the 401 and 403 responses. This service provider issues no redirects.

`TestUnknownEndpointsAnswerWithSCIMErrors` asserts 404 for an unknown endpoint and 501 for `/Me`. `TestIfMatchGuardsChanges` sends a PATCH, a PUT and a DELETE with a stale entity-tag, and a PUT whose `If-Match` is not an entity-tag, and asserts 412 for each. `TestScopeDecidesRetrievalAndUpdate` asserts 403 for a create and a delete with a `scim.read` token and for a retrieval with a `scim.write` token. `TestBulkLimits` asserts 413 for a bulk request with one operation more than 1000 and for one larger than 1048576 bytes, each naming the limit exceeded.

There are two captured failing exchanges. In `precondition-failed`: the conformance client changes a User it created, then sends a PUT with an `If-Match` header that carries the version the User had before, and the service provider answers 412. In `not-found`: it sends a GET for a User that does not exist, and the service provider answers 404. Token requests, set-up and clean-up are not recorded. There is no captured passing exchange, because the requirement constrains the response to a request the service provider refuses.
