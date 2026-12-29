---
id: scimp-107
name: An ETag is in the ETag header and in meta.version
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
    sections: ["3.14"]
assertion_text: >-
  When supported, SCIM ETags MUST be specified as an HTTP header and SHOULD be
  specified within the 'version' attribute contained in the resource's 'meta'
  attribute.
summary: A service provider that supports ETags sends the resource's version in the ETag header and should repeat the same value in meta.version.
aliases:
  - ETag
  - meta.version
  - If-Match
  - If-None-Match
  - 412 Precondition Failed
---
## What this requires

RFC 7644 Section 3.14: "When supported, SCIM ETags MUST be specified as an HTTP header and SHOULD be specified within the 'version' attribute contained in the resource's 'meta' attribute."

Versioning is optional. A service provider that has it puts the entity-tag in the `ETag` header of a response that carries a resource, and in `meta.version` of the resource itself. RFC 7643 Section 3.1 ties the two together: "This value must be the same as the entity-tag (ETag) HTTP response header (see Sections 2.1 and 2.3 of [RFC7232])." An entity-tag that is not a strong validator is marked weak with the prefix `W/`. The client sends the value back in `If-None-Match` to retrieve a resource only if it has changed, and in `If-Match` to change it only if it has not.

## Why it exists

Two clients can hold the same resource and each send a PUT built from what they read. Without a version the second one silently undoes the first. Section 3.14 names the purpose of ETags as "performing conditional retrievals and ensuring that clients do not inadvertently overwrite each other's changes, respectively." The header serves generic HTTP software. The copy in `meta.version` serves a list response, where one HTTP response holds many resources and a single header cannot describe them.

## What non-compliance looks like

A service provider puts a version in `meta.version` and sends no `ETag` header, so an HTTP library that handles conditional requests has nothing to work with. Another sends both with different values, such as a hash in the header and a counter in the body. The client takes `meta.version` from a list, sends it as `If-Match`, and gets 412 for a resource that nobody has changed.

## How ProtocolSoup tests it

`GenerateETag` in `resources.go` makes a weak entity-tag from the resource's version number. `writeResource` in `handlers.go` sets the `ETag` header from `meta.version`, so both come from one value. `notModified` handles `If-None-Match`, and `preconditionFailed` handles `If-Match`.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and asserts that the `ETag` header is not empty, equals `meta.version` and begins `W/"`. `TestConditionalRetrieval` sends three `If-None-Match` values that match the current entity-tag and asserts 304 with no body and the same `ETag`. A value that does not match gets 200. `TestIfMatchGuardsChanges` sends a PATCH, a PUT and a DELETE with `W/"999"`, and a PUT with a value that is not an entity-tag, and asserts 412 for each and that no change was applied. A PATCH with the current value gets 200.

The captured passing exchange is `etag-header-and-meta-version`. The conformance client retrieves a User it created. The `ETag` header of the response and the `meta.version` of the User are the same entity-tag. The captured failing exchange is `if-match-with-an-old-version`. The client changes a User it created, and then sends a PUT with an `If-Match` header that carries the entity-tag the User had before. The service provider answers 412 and does not overwrite the change. In both, the token request and the requests that create and delete the User are not recorded.
