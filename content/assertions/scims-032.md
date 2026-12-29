---
id: scims-032
name: Extension attributes sit under the extension's schema URI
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
  - rfc: RFC 7643
    sections: ["3.3"]
assertion_text: >-
  Except for the base object schema, the schema extension URI SHALL be used as
  a JSON container to distinguish attributes belonging to the extension
  namespace from base schema attributes.
summary: Attributes of a SCIM schema extension sit in a JSON object named by the extension's schema URI, apart from the base schema's attributes.
aliases:
  - extension namespace
  - enterprise User department
  - schema URI as JSON key
  - urn:ietf:params:scim:schemas:extension:enterprise:2.0:User
  - employeeNumber
---
## What this requires

RFC 7643 Section 3.3: "Except for the base object schema, the schema extension URI SHALL be used as a JSON container to distinguish attributes belonging to the extension namespace from base schema attributes."

Attributes of the base schema, such as `userName`, sit at the top level of the JSON object. Attributes of an extension do not. A User with a `department` has a member whose name is `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` and whose value is an object, and `department` is a member of that object. The same holds for requests and responses. The URI also has to appear in `schemas`, which Section 3 says indicates "the namespaces of the SCIM schemas that define the attributes present in the current JSON structure".

## Why it exists

Anyone can define an extension, and two of them can choose the same attribute name. Section 3 gives the reason for the container: "This avoids attribute name conflicts that may arise due to conflicts from separate schema extensions." With each extension in its own object, a `department` from one vendor and a `department` from the enterprise extension can exist on the same User. A name added to the core schema later would not collide with either.

## What non-compliance looks like

A client posts `"department":"Security"` at the top level of a User. A service provider that ignores unknown attributes answers 201 and drops the value, and the client assumes the department was stored. A service provider that flattens the extension in its responses causes the reverse: a conforming client looks under the extension's URI, finds nothing there, and clears the department in its own directory.

## How ProtocolSoup tests it

The `User` type in `resources.go` holds the enterprise attributes in one member whose JSON name is the extension's URI, so a User is read and written with that container. `checkUser` in `handlers.go` refuses a User that carries the container when `schemas` does not name the extension, with 400 `invalidSyntax`.

`TestSchemasAttributeIsChecked` posts a User that has the container with a `department` while `schemas` lists only the core User schema, and asserts 400 `invalidSyntax`. The same container with both URIs in `schemas` is answered 201. `TestFilterOperators` shows that the attribute stays addressable in its namespace. A filter that names `department` by the full extension URI returns the one fixture User that has it, and so does a filter on `employeeNumber` written without the URI.

The captured passing exchange is `extension-attributes-in-their-container`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body carries the `department` of the enterprise User extension in a JSON object named by the extension's schema URI. The User the service provider returns carries it the same way. The captured failing exchange is `extension-container-schemas-does-not-name`. The conformance client sends a POST to `/Users` that carries the extension's container while `schemas` names the core User schema only. The service provider answers 400 with the `scimType` `invalidSyntax`. The token requests and the clean-up are not recorded.
