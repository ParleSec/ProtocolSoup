---
id: scimp-056
name: A failed PATCH is answered with a SCIM error response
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.2"]
assertion_text: >-
  If a request fails, the server SHALL return an HTTP response status code and
  a JSON detail error response as defined in Section 3.12.
summary: A SCIM PATCH that fails is answered with an HTTP error status and a JSON body in the SCIM error format.
aliases:
  - SCIM error response
  - urn:ietf:params:scim:api:messages:2.0:Error
  - invalidPath
  - PATCH 400
---
## What this requires

RFC 7644 Section 3.5.2: "If a request fails, the server SHALL return an HTTP response status code and a JSON detail error response as defined in Section 3.12."

Section 3.12 defines the body. It is identified by the URI `urn:ietf:params:scim:api:messages:2.0:Error` in `schemas`. Its `status` is REQUIRED and is "The HTTP status code (see Section 6 of [RFC7231]) expressed as a JSON string." Its `scimType` is "A SCIM detail error keyword." and its `detail` is "A detailed human-readable message." Both of these are OPTIONAL. Several keywords in Table 9 apply to PATCH. `invalidPath` is for a path that "was invalid or malformed (see Figure 7)." and `noTarget` is for one that selects nothing. `mutability`, `invalidValue` and `uniqueness` apply too.

## Why it exists

A PATCH can fail in many ways that share the status 400: a path that does not parse, a `replace` whose filter matches nothing, an attribute that cannot be changed, a value of the wrong type. The status alone does not tell them apart, and the client reacts differently to each. A `noTarget` may mean its copy of the resource is out of date. An `invalidPath` means its own mapping is wrong, and no retry will help. A format shared by every service provider lets a client decide this in one piece of code.

## What non-compliance looks like

A client sends a PATCH whose path names an attribute the service provider does not have. It gets 400 with an HTML page from a proxy or framework, or a JSON object with a layout of its own. The client cannot find `scimType`, logs a generic failure and tries the same request again. Another service provider answers 200 and puts an error in the body. The client looks at the status and records a success.

## How ProtocolSoup tests it

`parsePatchRequest` and `applyPatch` in `patch.go` return an error with a status, a `scimType` and a `detail`. `applyPatch` puts the number of the failing operation and its `op` in the `detail`. `handlePatchUser` and `handlePatchGroup` in `handlers.go` pass the error to `WriteError` in `errors.go`, which sends the status and an `application/scim+json` body with the Error URI and the `status` as a string.

`TestPatchRequestMustBeWellFormed` sends eighteen faulty PATCH bodies to a User. It asserts that each is answered 400 with a JSON body that has the Error URI alone in `schemas`, the string `400` as its `status`, and the `scimType` expected: `invalidSyntax`, `invalidValue`, `invalidPath` or `noTarget`. It then asserts that the User's title and `meta.version` have not changed. `TestPatchIsAtomic` sends two `replace` operations of which the second selects no value, and asserts 400 `noTarget`.

There is no captured passing exchange, because the requirement is about the response to a request the service provider refuses. The captured failing exchange is `failed-patch`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created whose path names no attribute of the User. The service provider answers 400 with a SCIM error whose `scimType` is `invalidPath`. The token request and the requests that create and delete the User are not recorded.
