---
id: scimp-081
name: A bulk POST, PUT or PATCH operation carries data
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
  data The resource data as it would appear for a single SCIM POST, PUT, or
  PATCH operation. REQUIRED in a request when "method" is "POST", "PUT", or
  "PATCH".
summary: A SCIM bulk operation whose method is POST, PUT or PATCH carries the resource data a single request would carry in its body.
aliases:
  - bulk operation data
  - bulk data required
  - invalidValue in a bulk request
  - SCIM Bulk POST without data
---
## What this requires

RFC 7644 Section 3.7 defines the sub-attributes of `Operations`. Its entry for `data` reads: "data The resource data as it would appear for a single SCIM POST, PUT, or PATCH operation. REQUIRED in a request when "method" is "POST", "PUT", or "PATCH"."

A client puts into `data` what it would otherwise send as the body of the request: a complete User or Group for POST and PUT, and for PATCH the message with its own `schemas` and `Operations`. A DELETE has no body, so it needs no `data`. A service provider treats an operation that lacks its `data` as a faulty operation. The same section says "Each operation corresponds to a single HTTP request against a resource endpoint.", so the fault belongs to that operation and is reported in its result, with a status and an error of its own.

## Why it exists

In a bulk request the HTTP body belongs to the bulk job, so each operation needs a place for what would have been its own body. `data` is that place. A POST without it names an endpoint and says nothing about the resource to create. A PUT without it is worse, because PUT replaces a resource: a service provider that took the missing value for an empty resource would clear the attributes of the one the path names.

## What non-compliance looks like

A client serialises a batch and drops `data` from a PUT because the object was empty on its side. A lenient service provider replaces the User with nothing but defaults and reports the status `200`, and the client records a successful update. Another service provider fails to parse the missing member and answers the whole bulk request with 500, so the client cannot tell which operation was at fault or whether the others were performed.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` checks the members of an operation before it sends the operation to a resource handler. When the method is not DELETE and `data` is empty, the operation is refused with 400 and the `scimType` `invalidValue`, and the detail names the method that needed it. `bulkFailure` puts that error in the `response` of the operation.

`TestBulkOperationNeedsItsMembers` sends one bulk request with five faulty operations. The first has no method and the second no path, and both are reported as 400 `invalidSyntax`. The other three are a PATCH, a PUT and a POST without `data`, each reported as 400 `invalidValue`. The bulk request itself is answered 200 with five results, and a GET of the User that the PATCH and the PUT named is still answered 200.

The captured passing exchange is `post-operation-with-data`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request whose POST operation carries the User in `data`. The service provider answers 200, and the operation has the status 201. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards.

The captured failing exchange is `post-operation-without-data`. The client sends a bulk request whose POST operation has a `bulkId` and no `data`. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the `scimType` `invalidValue`. The token request is not recorded, and the access token is revoked afterwards.
