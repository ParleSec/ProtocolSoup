---
id: scimp-057
name: A successful PATCH returns 200 with the resource, or 204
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
    sections: ["3.5.2"]
assertion_text: >-
  On successful completion, the server either MUST return a 200 OK response
  code and the entire resource within the response body, subject to the
  "attributes" query parameter (see Section 3.9), or MAY return HTTP status
  code 204 (No Content) and the appropriate response headers for a successful
  PATCH request.
summary: A successful SCIM PATCH is answered with 200 and the entire resource, or with 204 and no body. ProtocolSoup always answers 200.
aliases:
  - PATCH 200 or 204
  - 204 No Content
  - PATCH response body
  - SCIM PATCH response
---
## What this requires

RFC 7644 Section 3.5.2: "On successful completion, the server either MUST return a 200 OK response code and the entire resource within the response body, subject to the "attributes" query parameter (see Section 3.9), or MAY return HTTP status code 204 (No Content) and the appropriate response headers for a successful PATCH request."

A service provider picks one of two answers. With 200 the body is the whole resource as it is after the last operation, not only the attributes that changed. With 204 there is no body, and headers such as `ETag` carry what the client needs. The choice is taken away in one case: "The server MUST return a 200 OK if the "attributes" parameter is specified in the request." A client has to accept both answers and must not read a 204 as an incomplete one.

## Why it exists

A PATCH describes a change, not a result. The client does not always know what the resource looks like afterwards, because the service provider may have put a value into canonical form, cleared `primary` on another email or assigned a new `meta.version`. A full representation settles this in one exchange. The 204 is there for the opposite case, a large Group where sending every member back costs more than it tells. Any third answer, such as a 200 with part of the resource, would leave the client unable to tell a missing attribute from one that was not sent.

## What non-compliance looks like

A service provider answers 200 with only the attribute that was changed. The client treats the body as the entire User, as the RFC lets it, and clears the email addresses and the name in its own records. Or the service provider answers 200 with an empty body, and the client's JSON parser fails on a change that was in fact made. The client then repeats the request.

## How ProtocolSoup tests it

This service provider always answers a successful PATCH with 200 and the resource. `handlePatchUser` and `handlePatchGroup` in `handlers.go` end with a call to `writeResource`, which sends 200, the `ETag` and `Content-Location` headers, and the stored resource with its `meta`. The body is the entire resource unless the request has the `attributes` or `excludedAttributes` query parameter. A PATCH that changes nothing gets the same answer. No code path answers a PATCH with 204.

`TestPatchOperations` sends twelve PATCH requests to two Users. It asserts 200 for each and reads the outcome from the response body, for example the title that was added or the `emails` that are left after a `remove`.

The captured passing exchange is `patch-returns-the-resource`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created. The service provider answers 200, and the body is the entire User: its `id`, its `userName`, its `meta` and the title the PATCH set. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
