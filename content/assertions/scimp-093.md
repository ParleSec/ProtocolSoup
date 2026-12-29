---
id: scimp-093
name: Every bulk result but a failed POST carries a location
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
    sections: ["3.7.3"]
assertion_text: >-
  A "location" attribute that includes the resource's endpoint MUST be
  returned for all operations except for failed POST operations (which have no
  location).
summary: Every result in a SCIM bulk response names the resource's location, including failed PUT, PATCH and DELETE operations; only a failed POST has none.
aliases:
  - bulk location
  - failed POST has no location
  - location of a failed bulk operation
  - bulk PUT 404 location
---
## What this requires

RFC 7644 Section 3.7.3: "A "location" attribute that includes the resource's endpoint MUST be returned for all operations except for failed POST operations (which have no location)."

The part that is easy to miss is failure. A PUT, PATCH or DELETE that is refused still acted on a resource with a URL, and its result carries that URL. The examples in the section show it for a PUT and a PATCH with the status `412` and for a DELETE with the status `404`, each with a `location`. A failed POST created nothing, so the attribute is left out. The entry for `location` in Section 3.7 says the same: "REQUIRED in a response, except in the event of a POST failure."

## Why it exists

A `bulkId` is required only for POST, so the result of a failed PUT, PATCH or DELETE often has no other identifier. Its `location` is what ties the error to a resource. The absence of a location on a failed POST is useful too: a URL there would suggest that a resource exists, and a client might store it.

## What non-compliance looks like

A client sends twenty DELETE operations, and two results come back with the status `404` and nothing that says which Users they concern. The client cannot tell which of its records are stale. In the other direction, a service provider reports a POST that failed with 409 and gives the URL of the `/Users` endpoint as its location, and a client that takes the last path segment as the `id` stores `Users`.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` sets the location from the `Location` header for a POST that succeeded and from the operation's path for every other method, whether or not the operation succeeded. A POST that failed gets none. `bulkFailure` does the same for operations refused before they reach a handler, whether or not the path is that of a resource. An operation with no path has nothing to build a location from, and its result has none.

`TestBulkReportsEachFailure` checks the presence of `location` on nine results. It is absent from four POST operations that failed: a duplicate `userName`, a missing `bulkId`, the path `/Bulk`, and a reference to an undefined `bulkId`. It is present for a DELETE answered 404, an operation with the unsupported method GET, a PUT answered 412, a PATCH answered 200, and a DELETE of `/Devices/1`, which is refused with 400 because the path names no resource here. `TestBulkResolvesBulkIdReferences` checks the values: the User's location begins with the service provider's `/Users/` URL, and the PATCH of that User reports the same one.

The captured passing exchange is `locations-of-the-operations`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request with three operations: one creates a User, one tries to create a User with the same `userName` and fails with 409, and one replaces a User that does not exist and fails with 404. The first and the third carry a location. The failed POST carries none. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
