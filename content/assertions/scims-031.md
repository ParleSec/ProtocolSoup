---
id: scims-031
name: schemas includes the base schema of the resource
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
    sections: ["3.3"]
assertion_text: >-
  The "schemas" attribute MUST contain at least one value, which SHALL be the
  base schema for the resource.
summary: The schemas attribute of a SCIM resource always names the base schema of its resource type, with or without extension schemas beside it.
aliases:
  - schemas attribute
  - base schema URI
  - invalidSyntax
  - enterprise User extension
  - missing core User schema
---
## What this requires

RFC 7643 Section 3.3: "The "schemas" attribute MUST contain at least one value, which SHALL be the base schema for the resource."

For a User the base schema is `urn:ietf:params:scim:schemas:core:2.0:User`. It is present whatever else the resource carries. Extensions come in addition to it: "The "schemas" attribute MAY contain additional values indicating extended schemas that are in use." A resource that lists only the enterprise User extension is not valid, because an extension has no attributes such as `userName` and does not define a resource by itself. The position of the base schema in the array means nothing. Section 3: "Value order is not specified and MUST NOT impact behavior."

## Why it exists

`schemas` tells the receiver which definitions to read the JSON with. Without the base schema, `userName` and `name` belong to no schema the resource has declared, and a parser has to guess the resource type from the endpoint or from the extension. Section 3.3 explains why an extension cannot stand in for the base: "However, unlike LDAP, there is no inheritance model; all extensions are additive (similar to the LDAP auxiliary object class)." Naming the enterprise extension does not imply the User schema.

## What non-compliance looks like

A client that writes enterprise attributes replaces the array instead of adding to it, and posts a User whose `schemas` holds only the extension URI. A lenient service provider answers 201 and stores the array as sent. The next client to read that User looks for the core User schema in `schemas`, does not find it, and skips the resource as an unknown type.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` runs on every User and Group a client sends. It refuses an absent or empty `schemas` with 400 `invalidValue`. It refuses a URI that is not a schema of the resource type, a repeated URI, or an array without the base schema with 400 `invalidSyntax`. `checkUser` calls it before it looks at any other attribute.

`TestSchemasAttributeIsChecked` posts six faulty Users and asserts 400 with the expected `scimType` for each. One has no `schemas` and gets `invalidValue`. One names the Group schema, one repeats the User schema, and one names the enterprise extension without the core User schema: each gets `invalidSyntax`. The other two cover extension attributes that `schemas` does not name, and an absent `userName`. A seventh User names both the core schema and the extension, and is answered 201 with two `schemas` values.

The captured passing exchange is `base-schema-with-its-extension`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body's `schemas` names the core User schema, the base schema of the resource, with the enterprise User extension. The service provider answers 201. The captured failing exchange is `extension-without-the-base-schema`. The conformance client sends a POST to `/Users` whose `schemas` names the enterprise User extension and not the core User schema. The service provider answers 400 with the `scimType` `invalidSyntax`. The token requests and the clean-up are not recorded.
