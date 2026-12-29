---
id: scimp-030
name: An unrecognized filter operator is answered with invalidFilter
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
    sections: ["3.4.2.2"]
assertion_text: >-
  Providers MUST decline to filter results if the specified filter operation
  is not recognized and return an HTTP 400 error with a "scimType" error of
  "invalidFilter" and an appropriate human-readable response as per Section
  3.12.
summary: A service provider that does not recognize a filter operator refuses the query with HTTP 400, scimType invalidFilter and a readable detail.
aliases:
  - invalidFilter
  - unsupported filter operator
  - regex in a SCIM filter
  - unknown filter operation
---
## What this requires

RFC 7644 Section 3.4.2.2: "Providers MUST decline to filter results if the specified filter operation is not recognized and return an HTTP 400 error with a "scimType" error of "invalidFilter" and an appropriate human-readable response as per Section 3.12."

Three things follow. The service provider returns no results. The status is 400 and the `scimType` is `invalidFilter`. The body also says, for a person, what was wrong. Section 3.12 names the member that carries this, `detail`: "A detailed human-readable message." The filtering section gives an example of the text: "For example, if a client specified an unsupported operator named 'regex', the service provider should specify an error response description identifying the client error, e.g., 'The operator 'regex' is not supported.'" The rule is needed because the operator set is open: "Providers MAY support additional filter operations if they choose."

## Why it exists

A client can meet a service provider that lacks an operator it has used elsewhere. The dangerous answer is one that looks like success. If the unknown expression is ignored, the client gets more resources than it asked for. If it is taken as false, the client gets none. Neither response says that the filter was not applied. The `scimType` lets the client's code tell this error from other 400 responses, and the `detail` tells its operator which part of the filter to change.

## What non-compliance looks like

A client asks for `userName regex "^tmp-.*"` so that it can deactivate temporary accounts. The service provider does not know `regex`, discards the filter, and answers 200 with the whole directory. The client deactivates everyone on the page. A milder failure is a 500, or a 400 with no `scimType` and no `detail`, which leaves the client unable to tell a bad operator from a malformed request.

## How ProtocolSoup tests it

`parseAttrExpr` in `filter.go` checks the operator against the nine comparison operators of Table 3 and `pr`. Anything else ends the parse with a message that names the operator as the client wrote it and says it is not supported. `ErrInvalidFilter` in `errors.go` puts that message in `detail`, with status 400 and the `scimType` `invalidFilter`. `WriteError` sends it as a SCIM error body. Parsing comes before any resource is read, so nothing is filtered.

`TestInvalidFiltersAreRefused` in `query_test.go` sends `userName regex "a.*"` to `GET /Users`, with thirty-three other filters that must be refused. For each it asserts status 400, `scimType` `invalidFilter`, a `status` member with the string value `400`, and a `detail` that is not empty.

The captured failing exchange is `unrecognized-operator`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a query whose filter uses `regex`, which is no filter operator. The service provider answers 400 with the `scimType` `invalidFilter` and a `detail` that says what it did not accept. The token request is not recorded, and the access token is revoked afterwards. There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchange is that response.
