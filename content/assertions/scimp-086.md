---
id: scimp-086
name: A bulk job goes on past a failed operation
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
  The service provider MUST continue performing as many changes as possible
  and disregard partial failures.
summary: A service provider keeps processing a SCIM bulk job after an operation fails, unless the client sets failOnErrors.
aliases:
  - failOnErrors
  - bulk partial failure
  - bulk job continues after an error
  - SCIM bulk is not a transaction
---
## What this requires

RFC 7644 Section 3.7: "The service provider MUST continue performing as many changes as possible and disregard partial failures."

A bulk job is not a transaction. An operation that fails is reported as failed, the ones before it stay done, and the ones after it are still attempted. The client can change this: "The client MAY override this behavior by specifying a value for the "failOnErrors" attribute." Its value is "An integer specifying the number of errors that the service provider will accept before the operation is terminated and an error response is returned." Section 3.7.3 repeats the default: "If the "failOnErrors" attribute is not specified or the service provider has not reached the error limit defined by the client, the service provider will continue to process all operations."

## Why it exists

The operations of a provisioning batch are mostly unrelated. One User with a duplicate `userName` is no reason to hold back the rest of the import. If stopping were left to each service provider, a client could not know what state a partly failed job leaves behind. The rule gives it one default, and `failOnErrors` lets it ask for an early stop when later operations make no sense without the earlier ones.

## What non-compliance looks like

A client sends 500 operations without `failOnErrors`. The third fails with 400, and the service provider stops there and returns three results, or rolls back the first two. The client expected 500 results. It either treats the 497 missing ones as done, which leaves accounts uncreated or not deactivated, or it sends the whole job again.

## How ProtocolSoup tests it

`runBulk` in `bulk.go` goes through the operations and records a result for each one, whether it failed or not. It counts the results outside the 200 series and stops only when `failOnErrors` is above zero and the count has reached it. An operation that refers by `bulkId` to a resource that was not created cannot be performed, and it is reported with 409 while the others go on.

`TestBulkReportsEachFailure` sends seven operations that fail, then a PATCH that sets a User's `nickName`, and last a DELETE that fails. It asserts nine results, the status 200 for the PATCH, and, with a GET, that the `nickName` was changed. `TestBulkStopsAtFailOnErrors` covers the override. With `failOnErrors` set to 2 it sends two DELETE operations for unknown Users and a third for a User that exists. It asserts that two results are returned and that a GET still finds the third User.

The captured passing exchange is `bulk-continues-after-a-failure`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with three operations. The second replaces a User that does not exist and fails with 404. The service provider performs the third all the same: the first and the third have the status 201. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider does, and no request a client sends is refused under it.
