---
id: scims-064
name: A complex attribute definition lists its subAttributes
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  When an attribute is of type "complex", there SHOULD be a corresponding
  schema attribute "subAttributes" defined, listing the sub-attributes of the
  attribute.
summary: The definition of a complex attribute in a Schema resource lists its sub-attributes in subAttributes.
aliases:
  - subAttributes
  - complex attribute
  - type complex
  - sub-attribute definition
---
## What this requires

RFC 7643 Section 7, in the definition of an attribute's `type`: "When an attribute is of type "complex", there SHOULD be a corresponding schema attribute "subAttributes" defined, listing the sub-attributes of the attribute."

A complex attribute, such as `name` or `emails`, has a JSON object as its value, or an array of them. Its definition in the Schema resource should say which members that object has. The next entry in the section gives the form: ""subAttributes" has the same schema sub-attributes as "attributes"." Each sub-attribute is therefore defined as fully as a top-level attribute, with its own `type`, `description`, `required`, `caseExact`, `mutability`, `returned` and `uniqueness`.

## Why it exists

For a complex attribute, `type` tells a client only that an object is expected. What the client needs is one level down. The sub-attributes of one complex attribute can also behave differently from one another. In the Group schema here, `members` is `readWrite`, its `value` is `immutable` and its `display` is `readOnly`. Without `subAttributes` a client sees only that `members` can be written, and finds out about the rest from error responses.

## What non-compliance looks like

`GET /Schemas/urn:ietf:params:scim:schemas:core:2.0:User` returns an `emails` attribute of type `complex` with no `subAttributes`, or with an empty array. A client that builds its mapping from the schema cannot offer `emails.value` or `emails.type`. It may send an array of plain strings, or a member the service provider does not know, and the service provider answers 400 or drops the value. The client also cannot tell which sub-attributes a filter may name.

## How ProtocolSoup tests it

The schema definitions in `discovery.go` give a `SubAttributes` list to every attribute whose `Type` is `complex`. For the User that includes `name`, `emails`, `phoneNumbers`, `addresses` and `groups`, for the Group `members`, and for the enterprise extension `manager`. `completeAttributes` fills in the default characteristics of sub-attributes as it does for attributes.

`TestSchemasAreListedAndDescribeTheirAttributes` walks every attribute of every Schema that `GET /scim/v2/Schemas` returns. It fails if an attribute of type `complex` has no `subAttributes` or an empty list. It applies the same checks to each sub-attribute as to its parent: a name, a known type, a description, Booleans for `multiValued`, `required` and `caseExact`, and a defined keyword for `mutability`, `returned` and `uniqueness`. It also fails if a sub-attribute is itself complex, or if a simple attribute lists `subAttributes`.

The captured passing exchange is `complex-attributes-list-sub-attributes`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas`. Each attribute of type `complex` in the schemas of the list has a `subAttributes` that lists its sub-attributes. The token request is not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
