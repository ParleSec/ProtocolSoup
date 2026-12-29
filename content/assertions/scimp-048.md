---
id: scimp-048
name: A PATCH body carries the PatchOp schema URI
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
  The body of each request MUST contain the "schemas" attribute with the URI
  value of "urn:ietf:params:scim:api:messages:2.0:PatchOp".
summary: Every SCIM PATCH body has a schemas attribute with the PatchOp message URI, which says that the body is a list of operations and not a resource.
aliases:
  - PatchOp
  - urn:ietf:params:scim:api:messages:2.0:PatchOp
  - schemas missing in PATCH
  - PATCH request body
---
## What this requires

RFC 7644 Section 3.5.2: "The body of each request MUST contain the "schemas" attribute with the URI value of "urn:ietf:params:scim:api:messages:2.0:PatchOp"."

The URI names a message, not a resource type. A client sends `schemas` as an array with that one value, next to `Operations`. The URIs of the User or Group being changed do not belong there: they are in the resource, and an operation that needs one puts it in its `path`. A service provider checks the attribute before it applies anything. The section sets no error keyword for a missing one. Table 9 describes `invalidValue` with "A required value was missing, or the value specified was not compatible with the operation or attribute type (see Section 2.2 of [RFC7643]), or resource schema (see Section 4 of [RFC7643])."

## Why it exists

Each SCIM body says what it is through `schemas`: a resource, a search request, a bulk request, an error. Without the PatchOp URI a service provider has to guess from the shape of the body. A client that sends a partial User with PATCH, which some HTTP APIs accept as a merge, would have its body read as a PATCH request with no operations. With the URI required, that mistake is refused by name at the first request.

## What non-compliance looks like

A client sends `{"Operations": [...]}` with no `schemas`. The service provider applies it and answers 200. The client ships that way, and its requests fail at the next service provider that does check. Or a client sends a User body with the User schema URI and a new title, and the service provider finds no operations, does nothing and answers 200. The client believes the title was changed.

## How ProtocolSoup tests it

`parsePatchRequest` in `patch.go` passes the `schemas` of the body to `checkSchemas` in `handlers.go`, with the PatchOp URI as the one value allowed. An absent or empty array gets 400 with the `scimType` `invalidValue`. An array with any other URI, or with the PatchOp URI twice, gets 400 `invalidSyntax`. Both happen before an operation is read.

`TestPatchRequestMustBeWellFormed` sends thirteen PATCH bodies to a User and asserts 400 and a `scimType` for each. Two of them are about this rule. A body with one valid operation and no `schemas` gets `invalidValue`. The same operation under the User schema URI gets `invalidSyntax`.

The captured passing exchange is `patch-with-the-patchop-uri`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created whose body names the PatchOp URI in `schemas`, and the service provider answers 200. The captured failing exchange is `patch-without-schemas`. The client sends a PATCH to a User it created whose body has `Operations` and no `schemas` attribute, and the service provider answers 400. In both, the token request and the requests that create and delete the User are not recorded.
