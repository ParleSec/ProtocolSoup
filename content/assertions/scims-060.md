---
id: scims-060
name: A schema extension says whether it is required
protocols:
  - scim
use_cases:
  - user-provisioning
  - discovery
actors:
  - scim-service-provider
patterns:
  - back-channel
  - metadata-discovery
problem_domains:
  - provisioning
  - discovery
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["6"]
assertion_text: >-
  required A Boolean value that specifies whether or not the schema extension
  is required for the resource type. If true, a resource of this type MUST
  include this schema extension and also include any attributes declared as
  required in this schema extension. If false, a resource of this type MAY
  omit this schema extension. REQUIRED.
summary: Each schema extension a ResourceType lists carries a Boolean that tells clients whether a resource of that type has to include the extension.
aliases:
  - schemaExtensions required
  - required extension
  - enterprise extension optional
  - omit schema extension
---
## What this requires

RFC 7643 Section 6 defines the second sub-attribute of a `schemaExtensions` entry: "required A Boolean value that specifies whether or not the schema extension is required for the resource type. If true, a resource of this type MUST include this schema extension and also include any attributes declared as required in this schema extension. If false, a resource of this type MAY omit this schema extension. REQUIRED."

The closing word applies to `required` itself: every entry has to state it, as a JSON `true` or `false`. The value then binds both sides. With `true`, a resource without the extension does not conform, and neither does one that includes the extension but leaves out an attribute the extension declares as required. With `false`, a resource without the extension is complete.

## Why it exists

A client has to know before it sends its first POST whether a User made of core attributes alone will be accepted. The Schema resource of the extension cannot tell it. That resource says which attributes are required within the extension, not whether the extension has to be present at all. That fact belongs to the pairing of an extension with a resource type, so it is stated in the ResourceType. Without it, a client learns the answer by having creations refused.

## What non-compliance looks like

A service provider's serializer leaves out Booleans that are false, so the entry has a `schema` and no `required`. The client cannot tell an optional extension from an incomplete answer. In another case the entry says `false`, and `POST /Users` without the extension is answered 400. The client followed the published metadata and its user is not provisioned.

## How ProtocolSoup tests it

`GetResourceTypes` in `discovery.go` lists the enterprise User extension on the User resource type with `Required` set to false, and the `SchemaExtension` type always writes the member, so `false` appears on the wire. `checkUser` in `handlers.go` accepts a User that names only the core schema. If a User carries enterprise attributes, `schemas` has to name the extension.

`TestResourceTypesNameTheirSchemas` asserts that `required` is a Boolean in every `schemaExtensions` entry. `TestSchemasAttributeIsChecked` covers the other side with POST requests to `/Users`. A User that carries enterprise attributes while its `schemas` names only the core schema is answered 400 `invalidSyntax`, and so is one whose `schemas` names the extension without the core schema. A User that names both and has a department is answered 201 with two values in `schemas`. `TestResourceTypeNamesAndEndpointsAreUnique` ties the two together. It asserts that every schema extension in `/ResourceTypes` is published with `required` false, then creates a User without the extension and asserts 201 with the core schema alone in `schemas`.

The captured passing exchange is `extension-that-is-not-required`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/ResourceTypes`, where the User resource type's schema extension has `required` false. It then creates a User with POST that omits the extension, and the service provider answers 201. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement is about what the service provider accepts and no client request is refused under it.
