---
id: scimp-082
name: A bulk response operation carries the resource's location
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.7"]
assertion_text: >-
  location The resource endpoint URL. REQUIRED in a response, except in the
  event of a POST failure.
summary: Each operation in a SCIM bulk response carries the URL of the resource it acted on, unless it is a POST that failed.
aliases:
  - bulk response location
  - location of a bulk operation
  - BulkResponse Operations location
  - id of a User created in bulk
---
## What this requires

RFC 7644 Section 3.7 defines the sub-attributes of `Operations`. Its entry for `location` reads: "location The resource endpoint URL. REQUIRED in a response, except in the event of a POST failure."

A service provider puts the URL of the resource in the result of each operation: the URL of the new resource for a POST that succeeded, and the URL of the resource the path named for a PUT, PATCH or DELETE, whether or not it succeeded. A failed POST has no location because it created nothing. Section 3.7.3 states the rule again for the whole response: "A "location" attribute that includes the resource's endpoint MUST be returned for all operations except for failed POST operations (which have no location)."

## Why it exists

A single POST gives the client the new resource's URI in the HTTP `Location` header. A bulk response has one set of headers for many operations, so the URL has to travel in the result of each one. It matters most for a POST, because the service provider issues the `id`, and the result need not carry the resource itself: "For normal completion, the server MAY elect to omit the response body." Without `location` the client would then know that a User was created and have no identifier to update or delete it with.

## What non-compliance looks like

A client creates several Users in one bulk request. The service provider answers 200, and each result has the status `201` and a `bulkId`, but no `location`. The client cannot store the identifiers. It has to search for each User by `userName`, or it skips that step, treats the Users as absent on its next run and gets 409 for every one of them.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` sends each operation through the handlers a single request reaches. For a POST that succeeded it copies the `Location` header of that response into the result. For PUT, PATCH and DELETE it builds the URL from the Base URI and the path of the operation. `bulkFailure`, which reports an operation refused before it reaches a handler, leaves the location out for a POST and gives it for any other method that has a path, whether or not the path is that of a resource. An operation with no path has none.

`TestBulkResolvesBulkIdReferences` creates a Group and a User and then changes the User with PATCH, all in one request. It asserts that the User's location begins with the service provider's `/Users/` URL, that the PATCH reports the same location, and that a GET of the Group's location returns the Group. `TestBulkReportsEachFailure` sends nine operations and checks for each whether a location is present. A POST that failed has none, in four cases. A DELETE answered 404, a PUT answered 412 and a PATCH answered 200 each have one. So do two operations refused with 400 before they reach a handler: one with the method GET, and a DELETE of `/Devices/1`, a path that names no resource here.

The captured passing exchange is `operation-result-with-a-location`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request that creates a User. The operation of the response carries the location of the User, a URI under `/Users`. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
