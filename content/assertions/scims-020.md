---
id: scims-020
name: An id is unique across all resources of the service provider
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
  This identifier MUST be unique across the SCIM service provider's entire set
  of resources.
summary: Every id a SCIM service provider issues is unique across all of its resources, so a User and a Group never share one.
aliases:
  - unique resource id
  - id shared by a User and a Group
  - SCIM id collision
  - UUID resource identifier
---
## What this requires

RFC 7643 Section 3.1, on the common attribute `id`: "This identifier MUST be unique across the SCIM service provider's entire set of resources."

The scope is the whole service provider, not one resource type. A service provider that numbers its Users from 1 and its Groups from 1 breaks the rule as soon as both have a resource 1. The section also says who issues the value: "The value of the "id" attribute is always issued by the service provider and MUST NOT be specified by the client." The service provider therefore needs one identifier scheme that covers Users, Groups and any resource type it adds later. For a service provider with several tenants, RFC 7644 Section 6.2 sets the outer limit: "The service provider may choose to implement SCIM ids that are unique across all resources for all Tenants, but this is not required."

## Why it exists

An `id` travels without its resource type. A Group's `members` name their resources by `id`, and RFC 7643 Section 4.2 allows both Users and Groups there. A query against the Base URI returns Users and Groups in one list. A client that keeps a table of what it provisioned often keys it by `id` alone. In each case, an `id` two resources share points at both of them, and nothing in the value says which was meant.

## What non-compliance looks like

A service provider takes the `id` from the row number of a table per resource type. `POST /Users` answers 201 with `"id":"42"`, and `POST /Groups` later answers 201 with `"id":"42"` as well. A client that stores resources by `id` overwrites the User's entry with the Group's, and its next update or DELETE goes to the wrong resource. A Group member whose `value` is `42`, sent without a `type` or `$ref`, is ambiguous.

## How ProtocolSoup tests it

`CreateUser` and `CreateGroup` in `storage.go` each issue a new random UUID as the `id`, whatever the request carried. Users and Groups are kept in two tables with `id` as the primary key. Uniqueness between the two tables comes from the UUID: there is no separate lookup across them.

`TestResourceIdentifiers` creates three Users and a Group beside the demo resources, then sends `GET /scim/v2/?count=200`, a query of the Base URI that covers both resource types. It requires at least four resources and fails on any `id` that is empty, that repeats among the Users and Groups, or that holds the reserved word `bulkId`.

The captured passing exchange is `ids-differ-across-resource-types`. The conformance client, with an access token for the seeded SCIM client, creates a User and then a Group with POST. The service provider gives each an `id`, and the two differ. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
