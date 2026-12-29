---
id: scims-067
name: The case of a case-exact value is preserved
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
  For attributes that are case exact, the server SHALL preserve case for any
  value submitted.
summary: A service provider keeps the case of a value submitted for a case-exact attribute such as externalId.
aliases:
  - caseExact
  - externalId case
  - preserve case
  - case-exact value
---
## What this requires

RFC 7643 Section 7, in the definition of `caseExact`: "For attributes that are case exact, the server SHALL preserve case for any value submitted."

A service provider that receives `HR-0042x` for an attribute whose `caseExact` is `true` has to store and return `HR-0042x`. The next sentence gives the contrast: "If the attribute is case insensitive, the server MAY alter case for a submitted value." So lower-casing the domain of an email address is allowed, and lower-casing an `externalId` is not. Section 3.1 says of `externalId`: "This attribute has "caseExact" as "true" and a mutability of "readWrite"." Section 2.3.7 makes references case exact as well.

## Why it exists

A case-exact value is an identifier whose spelling belongs to whoever issued it. For `externalId` that is the client. Section 3.1 says its value "is always issued by the provisioning client", and that it lets the client "use a filter to locate the resource with an identifier from the provisioning domain". The filter compares by exact case. If the service provider changes the case when it stores the value, the client's own identifier no longer matches the client's own resource, and two identifiers that differ only in case collapse into one.

## What non-compliance looks like

A client creates a User with `externalId` `aB3dE`. The service provider normalises identifiers to lower case and answers 201 with `ab3de`. The client later queries `externalId eq "aB3dE"` and gets `totalResults` 0, because the comparison is case exact and the stored value is not what was sent. It concludes that the User is missing and tries to create it again. The conflict on `userName` then answers 409, and the synchronisation stops on that account.

## How ProtocolSoup tests it

`CreateUser` and `UpdateUser` in `storage.go` write the `externalId` to the store as it arrived, both in its own column and in the stored representation, and no step changes its case. The steps that do lower-case a value, in `values.go`, work on the domain of an email address and on some instant messaging addresses, which are case insensitive.

`TestServiceProviderSpecifiesNoExternalId` creates a User with the `externalId` `HR-7` and asserts that the response has exactly `HR-7`. It also asserts that a User created without one, and the seeded Users, have none. `TestExternalIdIsScopedToTheProvisioningDomain` checks the stored value through a query. It creates two Users with the `externalId` `HR-0042`, finds both with a filter for `HR-0042`, and finds none with a filter for `hr-0042`. A value lower-cased on the way in would reverse those two results.

The captured passing exchange is `case-of-a-case-exact-value-kept`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, creates a User with POST whose body has an `externalId` in mixed case. `externalId` is case exact, and the User the service provider returns has the value as it was sent. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement is about what the service provider does with a value and no client request is refused under it.
