---
id: scimp-053
name: PATCH operations work on the resource's own schemas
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
  For all operations, the value of the "schemas" attribute on the SCIM service
  provider's representation of the resource SHALL be assumed by default. If
  one of the PATCH operations modifies the "schemas" attribute, subsequent
  operations SHALL assume the modified state of the "schemas" attribute.
summary: PATCH paths are read against the schemas of the stored resource, and an operation that adds an extension changes them for the operations after it.
aliases:
  - schemas attribute in PATCH
  - enterprise extension PATCH
  - extension attribute path
  - invalidPath
---
## What this requires

RFC 7644 Section 3.5.2 has two sentences on this. "For all operations, the value of the "schemas" attribute on the SCIM service provider's representation of the resource SHALL be assumed by default." And: "If one of the PATCH operations modifies the "schemas" attribute, subsequent operations SHALL assume the modified state of the "schemas" attribute."

The `schemas` of a PATCH body names the PatchOp message and says nothing about the resource. The attributes a `path` may name come from the resource the service provider holds. A client can change that set without naming it: "Clients MAY implicitly modify the "schemas" attribute by adding (or replacing) an attribute with its fully qualified name, including schema URN."

## Why it exists

A `path` such as `title` or `department` is only a name. The client does not repeat the resource's schemas in the request, so taking them from the stored resource gives both sides one answer. The second sentence follows from the way operations run, in sequence, each on the result of the one before: "Each operation in the sequence is applied to the target resource; the resulting resource becomes the target of the next operation."

## What non-compliance looks like

A client gives a User its first enterprise attribute and, in the same request, changes it. The service provider checks both paths against the `schemas` the User had at the start, finds no enterprise extension and refuses the second operation with `invalidPath`. Or it stores the attribute and leaves `schemas` as it was, so the response has an extension object that `schemas` does not name, and a client that reads `schemas` first misses it.

## How ProtocolSoup tests it

`applyPatch` in `patch.go` runs the operations in order on one copy of the stored resource. `locate` in `schema.go` finds the attribute a path names in the core schema and the extensions of the resource's type. `target` in `patch.go` then accepts an extension attribute named without its schema URI only when the `schemas` of the resource names the extension, and otherwise answers 400 `invalidPath`. After each operation, `settleSchemas` brings `schemas` and the attributes into agreement, so the next operation works on that state. An attribute added by its fully qualified name adds the URI of its extension. An operation may also change `schemas` itself. It gets 400 `invalidValue` if it takes out an extension whose attributes the resource still has, or names a schema that is not one of the resource type. An extension stays in `schemas` when its last attribute is removed, until an operation takes it out.

`TestPatchAssumesTheResourcesSchemas` sends the same operation, a `replace` of `title`, to a User and to a Group. The User gives 200 and the Group 400 `invalidPath`. It then sends a User with no extension three operations that add an enterprise `department`, replace it and add a `costCenter`. It asserts 200, both URIs in `schemas`, the second `department` and the `costCenter`. On another User with no extension, an `add` of `department` by its short name gets 400 `invalidPath`. The same operation succeeds when the one before it adds the enterprise URI to `schemas`. A `replace` of `schemas` that leaves out the extension in use, or names an unknown schema, gets 400 `invalidValue`. Removing the `department` and then taking the URI out of `schemas` in one request leaves the core schema alone. `TestPatchOperations` ends by adding a `department` to a User with no extension, and asserts that `schemas` lists the enterprise URI after the core one.

The captured passing exchange is `operations-on-the-modified-schemas`. The conformance client sends a PATCH to a User that has no extension. The first operation adds the `department` of the enterprise User extension by its full name, and the second replaces it. The User the service provider returns lists the extension in `schemas` and has the second value. The captured failing exchange is `path-outside-the-resource-schemas`. The client sends a PATCH to a Group it created whose path is `title`, an attribute of the User schema and of none the Group names in `schemas`. The service provider answers 400 with the `scimType` `invalidPath`. The token request and the requests that create and delete the resources are not recorded.
