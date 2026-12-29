---
id: scimp-095
name: A bulk request over a limit is answered with 413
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
    sections: ["3.7.4"]
assertion_text: >-
  If either limit is exceeded, the service provider MUST return HTTP response
  code 413 (Payload Too Large).
summary: A bulk request with too many operations or too large a payload is answered with 413 (Payload Too Large).
aliases:
  - 413 Payload Too Large
  - SCIM bulk too large
  - maxOperations exceeded
  - maxPayloadSize exceeded
---
## What this requires

RFC 7644 Section 3.7.4: "If either limit is exceeded, the service provider MUST return HTTP response code 413 (Payload Too Large)."

The two limits are the maximum number of operations and the maximum payload size, which the service provider defines and can publish in its `ServiceProviderConfig`. The code is the same for both, although a request with too many operations may be a small body. It is the status of the HTTP response itself. The request is refused as a whole, so there is no BulkResponse and no result for any operation.

## Why it exists

A client that sends too much needs an answer it can act on without a person. 413 says that the request may be acceptable in smaller parts, where 400 says that it is malformed and 500 says that it might work later. With 413 a client can split the job and go on. The refusal also has to come before any work is done. A service provider that performed the first thousand operations and then answered 413 would leave the client unable to tell what had changed.

## What non-compliance looks like

A service provider with a limit of 1000 receives 1500 operations, performs the first 1000 and answers 200 with 1000 results. A client that does not count them takes the job as complete, and 500 changes are lost. Another answers 400 with `invalidSyntax`, and the client reports a fault in its own message format and stops.

## How ProtocolSoup tests it

`handleBulk` in `bulk.go` reads at most one byte more than `bulkMaxPayloadSize`, 1048576. If the body is longer than the limit it answers 413 without parsing it. Once the JSON is parsed and its `schemas` checked, it compares the number of operations with `bulkMaxOperations`, 1000, and answers 413 when there are more. Both checks come before `runBulk`, so no operation has been performed.

`TestBulkLimits` sends two requests over a limit. One has 1001 DELETE operations. The other has a single POST whose `title` alone is 1048576 characters long, which puts the body over the size limit. For each the test asserts the HTTP status 413, an error whose `status` is the string `413`, and a detail that names the limit.

There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal. The captured failing exchange, `more-operations-than-the-limit`, is that response. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with one operation more than the `maxOperations` the service provider publishes. Each operation is a DELETE of a User that does not exist. The service provider answers 413 and performs none. The token request and the request that reads the limit from `/ServiceProviderConfig` are not recorded, and the access token is revoked afterwards.
