---
id: scimp-085
name: A processed bulk job is answered with 200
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
    sections: ["3.7"]
assertion_text: >-
  If a bulk job is processed successfully, HTTP response code 200 OK MUST be
  returned; otherwise, an appropriate HTTP error code MUST be returned.
summary: A service provider answers a bulk job it has processed with 200 OK, even when operations in it failed, and answers one it could not process with an HTTP error.
aliases:
  - SCIM bulk status code
  - 200 OK bulk response
  - bulk partial failure status
  - POST /Bulk 400
---
## What this requires

RFC 7644 Section 3.7: "If a bulk job is processed successfully, HTTP response code 200 OK MUST be returned; otherwise, an appropriate HTTP error code MUST be returned."

The status code of the HTTP response is about the job, and the `status` of each entry in `Operations` is about that operation. Section 3.7.3 makes the difference plain. It introduces one example with the sentence "The following is an example in which all operations failed.", and the response it shows is still `HTTP/1.1 200 OK`. An HTTP error code is for a request the service provider did not process as a bulk job: a body that is not JSON, a message that is not a BulkRequest, a missing or insufficient access token, or a request over a limit. For the last of these Section 3.7.4 fixes the code, 413.

## Why it exists

A client has to know whether to read `Operations`. With 200 it does: the job ran, and each result says what happened. With an error code there are no results, and nothing in the job was performed. If one failed operation turned the whole response into a 400, a client would take the job as refused and send all of it again, including the operations that had already succeeded.

## What non-compliance looks like

A bulk request creates ten Users and one `userName` is taken. The service provider creates nine and answers 409 for the whole request. The client retries the job and now gets nine more conflicts. The opposite fault is a 200 for a body the service provider could not parse, with an empty `Operations`, which a client may record as a completed job.

## How ProtocolSoup tests it

`handleBulk` in `bulk.go` checks the request before it runs anything. A body over the size limit or with too many operations is answered 413. JSON that does not parse, a `schemas` that `checkSchemas` in `handlers.go` does not accept, and a request without `Operations` are answered 400. Once the operations have been run it writes a BulkResponse with 200, whatever their results.

`TestBulkReportsEachFailure` sends eight operations, seven of which fail, and asserts the status 200 and eight results. `TestBulkLimits` sends 1001 operations, and then a payload larger than 1048576 bytes, and asserts 413 for each. It also asserts 400 for a request with no `schemas` and for one with no `Operations`.

The captured passing exchange is `bulk-answered-with-200`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request the service provider processes, and the service provider answers with the status code 200. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards.

The captured failing exchange is `bulk-with-another-schema`. The client sends a POST to `/Bulk` whose `schemas` names the core User schema, so the service provider does not process it as a bulk job. The service provider answers 400. The token request is not recorded, and the access token is revoked afterwards.
