---
id: scims-015
name: schemas names only the resource type's schema and extensions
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
  - rfc: RFC 7643
    sections: ["3"]
assertion_text: >-
  The "schemas" attribute for a resource MUST only contain values defined as
  "schema" and "schemaExtensions" for the resource's defined "resourceType".
summary: The schemas array of a resource holds only the base schema and the schema extensions its resource type defines.
aliases:
  - schemaExtensions
  - Group schema on a User
  - unknown schema URI
  - invalidSyntax
  - enterprise User extension
---
## What this requires

RFC 7643 Section 3: "The "schemas" attribute for a resource MUST only contain values defined as "schema" and "schemaExtensions" for the resource's defined "resourceType"."

A resource type, described at `/ResourceTypes`, names one base schema and a list of extensions. Those URIs are the whole vocabulary of `schemas` for resources of that type. For the User type here they are the core User schema and the enterprise User extension. The Group schema has no place in a User, and neither does the URI of an extension the service provider does not list.

The base schema is always one of the values. Section 3 on core attributes: "This same value is also present in the resource's "schemas" attribute." A body whose `schemas` breaks the rule does not conform to the schema of the request. RFC 7644 Section 3.12 has `invalidSyntax` for a body that "did not conform to the request schema".

## Why it exists

The attributes a service provider can store are those of the schemas it knows for the type. A URI from outside that set announces attributes it has no definition for: no type, no mutability, no rule on what to return. If it accepted the URI, the client would take the extension to be supported. The closed set also makes discovery useful, because a client that reads `/ResourceTypes` knows in advance which URIs will be accepted.

## What non-compliance looks like

A client posts a User to `/Users` with the Group URI in `schemas`. A service provider that ignores the content of the array creates a User and returns it labelled as a Group, and a reader that selects its parser by that URI fails on `userName`. In another case the client names an extension the service provider does not have. It gets 201, assumes its extended attributes are stored, and finds them missing on the next read.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` compares each value with the base schema and the extensions of the resource type, and refuses any other with 400 `invalidSyntax`. It also refuses an array that lacks the base schema. `checkUser` allows the core User schema and the enterprise extension, and `checkGroup` allows the core Group schema only.

`TestSchemasAttributeIsChecked` posts a User whose `schemas` names only the Group schema, and asserts 400 `invalidSyntax`. It asserts the same for a User that names the enterprise extension without the core schema, and for one that carries enterprise attributes while `schemas` names the core schema only. A User that names both schemas and carries a `department` is answered 201 with two `schemas` values.

The captured passing exchange is `schemas-of-the-resource-type`. The conformance client creates a User with POST. The body's `schemas` names the core User schema and the enterprise User extension, which are the schema and the schema extension of the User resource type. The service provider answers 201. The captured failing exchange is `another-resource-types-schema`. The conformance client sends a POST to `/Users` whose `schemas` names the Group schema. The service provider answers 400 with the `scimType` `invalidSyntax`. The token requests and the clean-up are not recorded.
