---
id: scims-065
name: An attribute definition has a description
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  description The attribute's human-readable description. When applicable,
  service providers MUST specify the description.
summary: Every attribute definition in a Schema resource, sub-attributes included, carries a human-readable description.
aliases:
  - attribute description
  - schema attribute definition
  - attributes.description
  - subAttributes description
---
## What this requires

RFC 7643 Section 7 lists the sub-attributes of `attributes`, the member of a Schema resource that defines each attribute. One of them is: "description The attribute's human-readable description. When applicable, service providers MUST specify the description."

This is one level below the description of the Schema itself. Each attribute a service provider publishes needs a sentence that says what the attribute holds. The rule reaches sub-attributes too, because the same section says ""subAttributes" has the same schema sub-attributes as "attributes"." So `emails` needs a description, and so do `emails.value` and `emails.type`.

## Why it exists

An attribute's name and type do not settle what belongs in it. `userType`, `title` and `costCenter` are all strings, and a client that maps a directory to them has to know which directory field fits. The characteristics say how the value behaves, for example whether it is required or case exact, and not what it means. The description is where a service provider states the meaning, and for an attribute in its own extension there is no RFC text to fall back on. Leaving it out moves the question to a support channel, or to a guess that provisions wrong data without any error.

## What non-compliance looks like

`GET /Schemas` returns attribute definitions with `name`, `type` and the characteristics, and no `description`. A common partial form describes the top-level attributes and leaves the sub-attributes bare. A client that shows the schema to an administrator then lists `value`, `display`, `type` and `primary` under several attributes with nothing to say what each one holds. The administrator maps by name alone. The service provider accepts the values, since they are well formed, and the wrong data sits in the right place.

## How ProtocolSoup tests it

Every `Attribute` in the schema definitions of `discovery.go` has a `Description`, including the sub-attributes. For `userName` it is `Unique identifier for the User, typically used by the user to directly authenticate.` The `description` member is dropped from the JSON when it is empty, so an attribute defined without one would show up as a missing member.

`TestSchemasAreListedAndDescribeTheirAttributes` sends `GET /scim/v2/Schemas` and checks each attribute of each Schema, then each of its `subAttributes` with the same function. A definition with an empty or missing `description` fails the test, as does one with no `name` or with a `type` outside the RFC's data types. The test also requires that each Schema lists at least one attribute and that the User, Group and enterprise User schemas are present.

The captured passing exchange is `attribute-descriptions`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas`. Each attribute and sub-attribute in the schemas of the list has a description. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
