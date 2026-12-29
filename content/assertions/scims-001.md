---
id: scims-001
name: A SCIM resource names its schemas in a schemas attribute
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
    sections: ["2.1"]
assertion_text: >-
  SCIM resources are represented in JSON [RFC7159] format and MUST specify
  schema via the "schemas" attribute per Section 3.
summary: A SCIM resource names the schemas that define its attributes in a schemas attribute, and a service provider refuses one that does not.
aliases:
  - schemas attribute
  - missing schemas
  - schemas is required
  - urn:ietf:params:scim:schemas:core:2.0:User
---
## What this requires

RFC 7643 Section 2.1: "SCIM resources are represented in JSON [RFC7159] format and MUST specify schema via the "schemas" attribute per Section 3."

A client that creates or replaces a resource puts a `schemas` array in the JSON body, and a service provider puts one in every resource it returns. For a User the array holds `urn:ietf:params:scim:schemas:core:2.0:User`. Section 3 says what the attribute holds: "URIs that are used to indicate the namespaces of the SCIM schemas that define the attributes present in the current JSON structure". A body without it lacks a required value. RFC 7644 Section 3.12 has a `scimType` for that, `invalidValue`, whose description begins "A required value was missing".

## Why it exists

A JSON object says nothing about the vocabulary its member names come from. Section 2.1 defines a resource as "a collection of attributes identified by one or more schemas", so the schemas are part of what the resource is. The receiver needs them to know which attributes to expect, their types and their mutability. Section 3 names that use: "This attribute may be used by parsers to define the attributes present in the JSON structure that is the body to an HTTP request or response." Without the attribute, each side has to guess from the endpoint or from the member names, and two implementations can guess differently.

## What non-compliance looks like

A client posts `{"userName":"..."}` to `/Users`. A service provider that does not check creates the User and answers 201. The client's omission stays hidden until it meets a service provider that does check. The fault also occurs in the other direction: a service provider returns a User with no `schemas`, and a client that selects its parser by schema URI cannot tell which attributes belong to the core schema and which to an extension, so it drops the resource or misreads it.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` refuses a resource with no `schemas` with `invalidValue`. `checkUser` and `checkGroup` call it before they look at any other attribute, for a POST, a PUT and the result of a PATCH. In `resources.go`, `BaseResource` writes `schemas` into every User and Group the service provider returns.

`TestSchemasAttributeIsChecked` posts a User with a `userName` and no `schemas`, and asserts status 400, a `scimType` of `invalidValue` and a `status` member of `400` in the error body. Five other faulty bodies in the same test are refused with 400 too. The last request names the core User schema and the enterprise User extension, and the test asserts 201 and a returned `schemas` array of two values.

The captured passing exchange is `user-names-its-schema`. The conformance client creates a User with POST, and the body's `schemas` names the core User schema. The service provider answers 201, and the User it returns carries a `schemas` attribute that names the same schema. The captured failing exchange is `user-without-schemas`. The conformance client sends a POST to `/Users` with a body that has a `userName` and no `schemas` attribute. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
