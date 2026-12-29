---
id: scims-066
name: caseExact decides how a filter compares a string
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
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  caseExact A Boolean value that specifies whether or not a string attribute
  is case sensitive. The server SHALL use case sensitivity when evaluating
  filters.
summary: A filter compares a string attribute with or without regard to case, as the attribute's caseExact characteristic says.
aliases:
  - caseExact
  - case-sensitive filter
  - userName eq
  - externalId eq
  - case insensitive attribute
---
## What this requires

RFC 7643 Section 7 defines the characteristic: "caseExact A Boolean value that specifies whether or not a string attribute is case sensitive. The server SHALL use case sensitivity when evaluating filters."

The second sentence does not make every filter case sensitive. RFC 7644 Section 3.4.2.2 states the rule for the comparison: "When comparing attributes of type String, the case sensitivity for String type attributes SHALL be determined by the attribute's "caseExact" characteristic (see Section 2.2 of [RFC7643])." Where `caseExact` is `true`, `eq` matches only the same spelling. Where it is `false`, values that differ in case alone are equal. RFC 7643 Section 2.2 makes `false` the default. Section 3.1 sets it to `true` for `id` and `externalId`, and Section 4.1.1 says that `userName` "is case insensitive".

## Why it exists

A provisioning client uses a filter to decide whether to create a resource or update one. It asks for `userName eq` some value, and reads an empty list as permission to create. If the service provider compares `userName` by exact case, a directory that changes the case of a name makes the client create an account that already exists. The opposite error is as bad for `externalId`. Two identifiers in the client's own domain may differ in case alone, and a comparison that ignores case hands the client someone else's resource.

## What non-compliance looks like

A service provider holds a User whose `userName` is `Alice@example.com`. A client queries `userName eq "alice@example.com"` and gets 200 with `totalResults` 0, then sends a POST and is answered 409 `uniqueness`. It can neither find the User nor create it. Another service provider lower-cases both sides of every comparison. A query for `externalId eq "ab12"` returns the User whose `externalId` is `AB12`, and the client updates the wrong person.

## How ProtocolSoup tests it

`compareValue` in `filter.go` receives the attribute's definition with the two values. It passes both through `prepared` before it compares them. For an attribute of type `string` whose `CaseExact` is false, `prepared` applies Unicode case folding, so case makes no difference. Every string is put into Unicode Normalization Form C, which leaves case alone, so a case-exact comparison still tells upper from lower case. For `userName` it also applies the PRECIS comparison key from `userNameKey`. The definitions are those `discovery.go` publishes at `/Schemas`, with the common attributes in `schema.go`, where `id` and `externalId` are case exact.

`TestFilterOperators` creates three Users and runs a table of filters. Three bear on this rule directly. `userName eq "Q.ALPHA@EXAMPLE.COM"` matches the User `q.alpha@example.com`. An `id` written in upper case matches nothing. The `id` as issued matches its User. Each answer is 200 with the expected `totalResults`. `TestExternalIdIsScopedToTheProvisioningDomain` creates two Users with the `externalId` `HR-0042`. A filter for `HR-0042` returns both, and a filter for `hr-0042` returns none. `TestStringsArePreparedBeforeComparison` creates a User whose `displayName` and `externalId` hold the composed character U+00EB. A filter on `displayName` that spells the character as an "e" and a combining diaeresis matches the User in either case, because `displayName` is not case exact. The same spelling of the `externalId` matches, and its upper-case form does not, because `externalId` is case exact.

The captured passing exchange is `filter-follows-case-exact`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, has created a User with an `externalId` in mixed case. It queries for that `externalId` written in lower case, and the query returns nothing: `externalId` is case exact. It then queries for the `userName` written in upper case, and the query returns the User: `userName` is case insensitive. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange, because the requirement is about how the service provider evaluates a filter and no client request is refused under it.
