---
id: scims-025
name: externalId is scoped to the provisioning domain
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
    sections: ["3.1"]
assertion_text: >-
  The service provider MUST always interpret the externalId as scoped to the
  provisioning domain. While the server does not enforce uniqueness, it is
  assumed that the value's uniqueness is controlled by the client setting the
  value.
summary: A service provider treats externalId as the provisioning client's own identifier and does not enforce its uniqueness.
aliases:
  - externalId uniqueness
  - duplicate externalId
  - externalId filter
  - provisioning domain
  - 409 on externalId
---
## What this requires

RFC 7643 Section 3.1: "The service provider MUST always interpret the externalId as scoped to the provisioning domain. While the server does not enforce uniqueness, it is assumed that the value's uniqueness is controlled by the client setting the value."

An `externalId` has meaning only inside the domain of the client that issued it. A service provider therefore does not read it as an identifier of its own: it does not route on it, use it in place of `id`, or refuse a resource because another one carries the same value. Keeping the values distinct is the client's job. For service providers with several tenants, RFC 7644 Section 6.2 puts the scope in the same place: "The externalId, defined by the client, is required to be unique ONLY within the resources associated with the associated Tenant."

## Why it exists

Two provisioning clients can both number their employees from 1. Neither knows about the other, and neither has made a mistake. If the service provider demanded unique values, the second client's User would be refused because of a resource it may not even be allowed to see. If the service provider took `externalId` as a global key, one client's update could land on the other client's User.

## What non-compliance looks like

A service provider puts a unique index on `externalId`. The second `POST /Users` that carries `0042` is answered 409 with the `scimType` `uniqueness`. The client looks for a duplicate `userName`, finds none, and cannot provision the User. A client can break the assumption as well. If it reuses an `externalId`, a filter on that value returns two Users, and a client that takes the first result updates whichever one happens to come first.

## How ProtocolSoup tests it

`CreateUser` in `storage.go` checks only the `userName` for a conflict. The `external_id` column has an ordinary index and no unique constraint. `compareValue` in `filter.go` compares the attribute with regard to case, following its `caseExact` characteristic. This service provider has one provisioning domain and does not record which client issued a value.

`TestExternalIdIsScopedToTheProvisioningDomain` creates two Users with different `userName` values and the same `externalId`, `HR-0042`, and asserts 201 for both. The filter `externalId eq "HR-0042"` returns both Users. The same filter with `hr-0042` returns none, because the attribute is case exact.

The captured passing exchange is `same-external-id-twice`. The conformance client, with an access token for the seeded SCIM client, creates two Users with POST that carry the same `externalId`. The service provider answers 201 to both: the client that sets the value is the one that keeps it unique. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
