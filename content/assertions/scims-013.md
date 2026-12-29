---
id: scims-013
name: The schemas attribute is required in a resource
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["3"]
assertion_text: >-
  The "schemas" attribute is a REQUIRED attribute and is an array of Strings
  containing URIs that are used to indicate the namespaces of the SCIM schemas
  that define the attributes present in the current JSON structure.
summary: The schemas attribute is required in every SCIM resource, Groups included, and its value is an array of schema URIs.
aliases:
  - schemas is REQUIRED
  - array of schema URIs
  - Group without schemas
  - invalidValue
---
## What this requires

RFC 7643 Section 3: "The "schemas" attribute is a REQUIRED attribute and is an array of Strings containing URIs that are used to indicate the namespaces of the SCIM schemas that define the attributes present in the current JSON structure."

Two things follow. The attribute is present in every resource, in a request that creates or replaces one and in every response. Its value is an array of strings even when there is only one schema, so a bare string is the wrong type. Each string is a URI such as `urn:ietf:params:scim:schemas:core:2.0:Group`, and "Each String value must be a unique URI."

A request without the attribute lacks a required value, which RFC 7644 Section 3.12 reports with status 400 and the `scimType` `invalidValue`. The description of that keyword begins "A required value was missing".

## Why it exists

An attribute name has a meaning only within a schema. `displayName` is defined for a User and, separately, for a Group, and an extension may define a name that also occurs in another extension. The array tells the receiver which definitions apply. Section 3 describes the use: "This attribute may be used by parsers to define the attributes present in the JSON structure that is the body to an HTTP request or response." A parser can rely on that only if the attribute is always there and always has the same shape.

## What non-compliance looks like

A client posts a Group with a `displayName` and nothing else. A service provider that infers the schema from the endpoint answers 201, and the client's author concludes that `schemas` is optional. The next service provider answers the same body with 400. Shape matters as well: a service provider returns `schemas` as a single string, and a client that iterates over it reads one character at a time, or fails to decode the resource at all.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` refuses a resource with no `schemas` with 400 `invalidValue`. `checkUser` and `checkGroup` both start with it, so Users and Groups are held to the same rule.

`TestSchemasAttributeIsChecked` posts a User with a `userName` and no `schemas`, and a Group with a `displayName` and no `schemas`. For each it asserts status 400, the `scimType` `invalidValue` and a `status` member of `400`. It also creates a User that names the core schema and the enterprise extension, and asserts 201 and a returned `schemas` that is an array of two values.

The captured passing exchange is `resource-carries-schemas`. The conformance client creates a User with POST. The User the service provider returns carries the `schemas` attribute, an array of URIs. The captured failing exchange is `group-without-schemas`. The conformance client sends a POST to `/Groups` with a body that has a `displayName` and no `schemas` attribute. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
