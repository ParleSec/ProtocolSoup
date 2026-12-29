---
id: scims-007
name: A complex attribute has no complex sub-attributes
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["2.3.8"]
assertion_text: >-
  A complex attribute MUST NOT contain sub-attributes that have sub-attributes
  (i.e., that are complex).
summary: The sub-attributes of a complex SCIM attribute are all simple, so an attribute nests one level deep and no further.
aliases:
  - complex attribute
  - nested sub-attributes
  - subAttributes
  - custom schema extension design
---
## What this requires

RFC 7643 Section 2.3.8: "A complex attribute MUST NOT contain sub-attributes that have sub-attributes (i.e., that are complex)."

`name` is complex and its `givenName` is a string, which is allowed. A `name` whose `givenName` was itself an object with sub-attributes would not be. The rule constrains whoever defines a schema: the service provider for the resources it describes at `/Schemas`, and anyone who designs an extension.

The RFC makes one exception, for the resource that describes schemas. Section 7: "Unlike other core resources, the "Schema" resource MAY contain a complex object within a sub-attribute, and all attributes are REQUIRED unless otherwise specified." That is how a `Schema` resource can list the `subAttributes` of each of its `attributes`.

## Why it exists

SCIM's way of naming an attribute has room for one level. RFC 7644 Section 3.10 gives the form: "Complex attributes' sub-attributes are referenced via nested dot ('.') notation, i.e., {urn}:{Attribute name}.{Sub-Attribute name}." Its filter grammar takes at most one sub-attribute after an attribute name. A value two levels down would have no path, so a client could not filter on it, select it with `attributes`, or change it with a PATCH `path`. Every such value could be changed only by replacing its parent whole.

## What non-compliance looks like

A service provider publishes an extension at `/Schemas` with a complex attribute `office` whose sub-attribute `building` has the type `complex` and its own `floor`. A client that reads the schema sends a PATCH with the path `office.building.floor`. The path does not fit the grammar, and a conforming parser refuses it with `invalidPath`. A generic client that maps each attribute to one level of columns drops `floor` without an error, and the two sides hold different data.

## How ProtocolSoup tests it

`GetSchemas` in `discovery.go` returns the three schemas the service provider serves: User, Group and the enterprise User extension. Their complex attributes, such as `name`, `emails`, `members` and `manager`, define only simple sub-attributes.

`TestSchemasAreListedAndDescribeTheirAttributes` sends a GET to `/Schemas` and walks every attribute of every schema in the response. It fails if a sub-attribute has the type `complex`, if a complex attribute lists no `subAttributes`, or if a simple attribute has any. It also asserts that the three schemas are listed and that each can be retrieved alone at its own URI.

The captured passing exchange is `no-complex-sub-attributes`. The conformance client sends a GET to `/Schemas`. No sub-attribute of a complex attribute in the schemas the service provider lists is itself complex. The token request is not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
