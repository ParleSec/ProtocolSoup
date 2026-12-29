---
id: scims-023
name: An id does not contain the reserved word bulkId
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
    sections: ["3.1"]
assertion_text: >-
  The string "bulkId" is a reserved keyword and MUST NOT be used within any
  unique identifier value.
summary: No SCIM identifier contains the string bulkId, because bulk requests use it to mark a reference to a resource that has no id yet.
aliases:
  - bulkId reserved keyword
  - bulkId reference
  - bulk temporary identifier
  - id containing bulkId
---
## What this requires

RFC 7643 Section 3.1: "The string "bulkId" is a reserved keyword and MUST NOT be used within any unique identifier value."

A service provider must not issue an `id` that contains `bulkId` anywhere in it, not only at the start. The reservation belongs to bulk operations. In RFC 7644 Section 3.7.2 a client refers to a resource the same request will create by a temporary identifier: "The "bulkId" attribute value must be prepended with the literal "bulkId:"; e.g., if the bulkId is 'qwerty', the value is "bulkId:qwerty"." For an identifier scheme that produces only UUIDs or digits, the rule is met by construction. It needs a check where identifiers are built from names or other text.

## Why it exists

In a bulk request, a reference to a temporary identifier stands exactly where an `id` would stand, such as the `value` of a Group member. The service provider then has to swap it: "The service provider MUST replace the string "bulkId:qwerty" with the permanent resource id once created." It can only tell the two apart by the marker. If an issued `id` could hold the marker, an ordinary reference to an existing resource would look like a placeholder waiting to be replaced.

## What non-compliance looks like

A service provider builds each `id` from the `userName` and accepts a User called `bulkId:qwerty`. A later bulk request creates another User with the `bulkId` `qwerty` and adds the first User to a Group by its `id`. The service provider reads that `id` as a reference to the new User and puts the wrong person in the Group. If no operation in the request defines `qwerty`, it refuses the operation, although the resource named exists.

## How ProtocolSoup tests it

`CreateUser` and `CreateGroup` in `storage.go` issue random UUIDs. A UUID is written in hexadecimal digits and hyphens, so it cannot spell the reserved word. On the other side of the reservation, `runBulk` in `bulk.go` finds each `bulkId:` reference in the path and data of an operation and puts the issued `id` in its place. A reference that no POST operation of the request defines is an `invalidValue` failure of that operation.

`TestResourceIdentifiers` creates three Users and a Group beside the demo resources and queries the Base URI with `count=200`. For every resource returned it lower-cases the `id` and fails if the result contains `bulkid`, so the check catches the word in any case. The same loop fails on an empty or repeated `id`.

The captured passing exchange is `id-without-the-reserved-word`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The `id` the service provider issues does not contain the string `bulkId`. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
