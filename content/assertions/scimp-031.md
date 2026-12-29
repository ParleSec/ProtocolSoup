---
id: scimp-031
name: caseExact decides the case sensitivity of a string comparison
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
  - rfc: RFC 7644
    sections: ["3.4.2.2"]
assertion_text: >-
  When comparing attributes of type String, the case sensitivity for String
  type attributes SHALL be determined by the attribute's "caseExact"
  characteristic (see Section 2.2 of [RFC7643]).
summary: A filter compares strings with or without regard to case as the attribute's caseExact characteristic says, so userName ignores case and externalId does not.
aliases:
  - caseExact
  - case-insensitive userName filter
  - externalId case sensitivity
  - string comparison in a SCIM filter
---
## What this requires

RFC 7644 Section 3.4.2.2: "When comparing attributes of type String, the case sensitivity for String type attributes SHALL be determined by the attribute's "caseExact" characteristic (see Section 2.2 of [RFC7643])."

`caseExact` is part of each attribute's definition in the schema. RFC 7643 Section 2.2 gives the default, ""caseExact" is "false" (i.e., case-insensitive)", and individual attributes override it. `userName` is case insensitive. `id` and `externalId` are case exact. RFC 7643 Section 3.1 says of `externalId`: "This attribute has "caseExact" as "true" and a mutability of "readWrite"." The service provider therefore has to look the characteristic up for each attribute a filter names. One setting for the whole filter, or the collation of the database column, is not enough. The rule applies to the value. Attribute names and operators are case insensitive in every filter.

## Why it exists

A client reads `caseExact` from `/Schemas` and plans its lookups by it. For `userName`, a client that holds `BJensen` has to find the account stored as `bjensen`, or it will try to create a second one. For `externalId` the opposite holds. The value is issued by the provisioning client, whose identifiers `HR-0042a` and `HR-0042A` may belong to two people. A match that ignored case would join them.

## What non-compliance looks like

A service provider compares every string byte for byte. A client looks for `userName eq "BJensen@example.com"`, gets `totalResults` 0, sends a POST to create the User, and is answered 409 `uniqueness` for an account it was just told does not exist. A service provider that ignores case everywhere returns two Users for one `externalId`, and the client updates the first.

## How ProtocolSoup tests it

`compareValue` in `filter.go` receives the attribute's definition with the two values. It passes both through `prepared` in the same file. When the type is `string` and `CaseExact` is false, that function applies Unicode case folding. It then brings every string, case exact or not, to Unicode Normalization Form C, so that two encodings of one character compare as equal. `userName` is also put through the PRECIS preparation that RFC 7644 Section 5 asks for. The definitions are the ones the service provider publishes at `/Schemas`, from `discovery.go`. Those of the common attributes `id` and `externalId` are in `schema.go`.

`TestFilterOperators` in `query_test.go` sends `userName eq "Q.ALPHA@EXAMPLE.COM"` and gets the User stored as `q.alpha@example.com`. It sends `id eq` with the User's `id` in upper case and gets nothing, then with the `id` as issued and gets the User. `TestExternalIdIsScopedToTheProvisioningDomain` in `values_test.go` creates two Users with the `externalId` `HR-0042`. The filter `externalId eq "HR-0042"` returns both, and `externalId eq "hr-0042"` returns neither. `TestStringsArePreparedBeforeComparison` creates a User whose `displayName` and `externalId` hold the composed character U+00EB. A filter on `displayName` that spells the character as an "e" and a combining diaeresis matches the User in either case, because `displayName` is not case exact. The same spelling of the `externalId` matches, and its upper-case form does not, because `externalId` is case exact.

The captured passing exchange is `comparison-follows-case-exact`. The conformance client, with an access token for the seeded SCIM client, created a User with an `externalId` in mixed case. It queries for that `externalId` written in lower case, and the query returns nothing: `externalId` is case exact. It then queries for the `userName` written in upper case, and the query returns the User: `userName` is case insensitive. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says how the service provider compares values, and no request a client sends is refused under it.
