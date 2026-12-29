---
id: scimp-080
name: A bulk operation names its path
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
  path The resource's relative path to the SCIM service provider's root. If
  "method" is "POST", the value must specify a resource type endpoint, e.g.,
  /Users or /Groups, whereas all other "method" values must specify the path
  to a specific resource, e.g., /Users/2819c223-7f76-453a-919d-413861904646.
  REQUIRED in a request.
summary: Every operation in a SCIM bulk request names a path, a resource type endpoint for POST and a specific resource for PUT, PATCH and DELETE.
aliases:
  - bulk operation path
  - invalidSyntax
  - relative path in a bulk request
  - bulk operation without a path
---
## What this requires

RFC 7644 Section 3.7 lists the sub-attributes of `Operations`, and this is the entry for `path`: "path The resource's relative path to the SCIM service provider's root. If "method" is "POST", the value must specify a resource type endpoint, e.g., /Users or /Groups, whereas all other "method" values must specify the path to a specific resource, e.g., /Users/2819c223-7f76-453a-919d-413861904646. REQUIRED in a request."

The path is relative to the service provider's root, so it starts at `/Users` and does not repeat the host or a prefix such as `/scim/v2`. What it names depends on `method`. A POST creates a resource whose `id` is not known yet, so it names the type. A PUT, PATCH or DELETE acts on one resource, so it names that one. In a response the member that identifies the resource is `location`.

## Why it exists

A bulk request has one URI, `/Bulk`, for all its operations, so the target that a single request has in its request line has to travel in the body. Tying the form of the path to the method keeps each operation equal to one HTTP request that exists. A DELETE of `/Users` would otherwise have to mean something, and the obvious reading is the removal of every User.

## What non-compliance looks like

A client sends a DELETE operation without a `path`, or with `/Users` because the `id` was empty when the request was built. A service provider that accepts the second deletes far more than the client meant. One that answers the whole bulk request with 400 loses the valid operations beside it. A client that sends an absolute URL in `path` works with service providers that tolerate it and fails with those that join it to their root.

## How ProtocolSoup tests it

`runBulkOperation` in `bulk.go` matches the path against `bulkPath`, which allows `/Users` or `/Groups`, alone or followed by one identifier. It reports a path that does not match, a POST to a specific resource, and any other method on a resource type endpoint with the status 400 and the `scimType` `invalidSyntax`. The operation is not performed.

`TestBulkOperationNeedsItsMembers` sends five incomplete operations. The second is a DELETE with no path, and the test asserts 200 for the bulk request and 400 `invalidSyntax` for that operation. `TestBulkReportsEachFailure` sends nine operations. One is a POST whose path is `/Bulk`, which is no resource type endpoint, and one is a DELETE of `/Devices/1`, a type this service provider does not have. Each is reported with 400 `invalidSyntax`. `TestBulkPathFitsItsMethod` sends a POST to the path of a User, a PUT and a DELETE to `/Users`, a PATCH to `/Groups` and a DELETE to `/ServiceProviderConfig`. It asserts 400 `invalidSyntax` for all five, and that the Users and the Group held before are still there and the Group's `displayName` is unchanged.

The captured passing exchange is `operation-with-a-path`. The conformance client sends a bulk request whose POST operation has the path `/Users`, a resource type endpoint. The service provider answers 200, and the operation has the status 201. The token request and the clean-up are not recorded. The captured failing exchange is `operation-without-a-path`. The client sends a bulk request whose operation has the method DELETE and no path. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the `scimType` `invalidSyntax`. The token request is not recorded.
