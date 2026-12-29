---
id: scims-016
name: A schema URI appears once in schemas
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
    sections: ["3"]
assertion_text: >-
  Duplicate values MUST NOT be included.
summary: Each schema URI appears at most once in the schemas array of a resource, and a request that repeats one is refused.
aliases:
  - duplicate schemas
  - repeated schema URI
  - invalidSyntax
  - unique URI in schemas
---
## What this requires

RFC 7643 Section 3, on the `schemas` attribute: "Duplicate values MUST NOT be included."

The same paragraph states it for the single value: "Each String value must be a unique URI." The array works as a set. A client lists each schema a resource uses once, and a service provider returns each once, including after a change that adds an extension the resource already had.

The RFC does not name a status code or `scimType` for a repeat. A body that breaks the rule does not conform to the schema for `schemas`, and RFC 7644 Section 3.12 has `invalidSyntax` for a body that "did not conform to the request schema". That is the keyword this service provider uses.

## Why it exists

A schema either applies to a resource or it does not, so a second mention adds no information. It does cause trouble for a receiver that acts on each value. A parser that loads one definition per URI registers the same attributes twice, and a store with one row per schema meets a conflict. Two resources with the same schemas also stop being equal when one lists a URI twice. A repeat usually signals a fault in the sender, such as a list appended to on every update.

## What non-compliance looks like

A client adds the enterprise URI to `schemas` each time it writes an extended attribute, without checking whether it is there. After three updates the PUT body names it three times. A service provider that stores the array as sent returns the three copies to every reader. A client that compares the array with its own list of two finds a difference and sends another update, which does not remove it.

## How ProtocolSoup tests it

`checkSchemas` in `handlers.go` records each URI as it goes through the array and refuses one it has already seen with 400 `invalidSyntax`. It runs for Users and for Groups, on POST and on PUT. For a PATCH, `settleSchemas` in `patch.go` calls it after each operation, and a repeat an operation wrote to `schemas` is refused with 400 `invalidValue`.

`TestSchemasAttributeIsChecked` posts a User whose `schemas` names the core User schema twice. It asserts status 400, the `scimType` `invalidSyntax` and a `status` member of `400`. The User it creates with the core schema and the enterprise extension, each named once, is answered 201 with two `schemas` values. `TestPatchAssumesTheResourcesSchemas` in `patch_test.go` sends a PATCH that replaces `schemas` with a value that names the enterprise extension twice, and asserts 400 with the `scimType` `invalidValue`.

The captured passing exchange is `no-repeated-schema-uri`. The conformance client creates a User with POST. The `schemas` array of the User the service provider returns names each of its two schemas once. The captured failing exchange is `repeated-schema-uri`. The conformance client sends a POST to `/Users` whose `schemas` names the core User schema twice. The service provider answers 400 with the `scimType` `invalidSyntax`. The token requests and the clean-up are not recorded.
