---
id: scims-028
name: meta.lastModified equals meta.created until a change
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
  lastModified The most recent DateTime that the details of this resource were
  updated at the service provider. If this resource has never been modified
  since its initial creation, the value MUST be the same as the value of
  "created".
summary: Until a SCIM resource is changed for the first time, its meta.lastModified is the same value as its meta.created.
aliases:
  - meta.lastModified
  - lastModified equals created
  - never modified resource
  - incremental sync filter
---
## What this requires

RFC 7643 Section 3.1 defines the `lastModified` sub-attribute of `meta`: "lastModified The most recent DateTime that the details of this resource were updated at the service provider. If this resource has never been modified since its initial creation, the value MUST be the same as the value of "created"."

A new resource therefore has a `lastModified` from the start. It is not absent, null or a few milliseconds later than `created`. A service provider that reads the clock twice while it creates a resource breaks the rule, because the two values have to be the same. After the first change `lastModified` moves and `created` does not.

RFC 7644 Section 3.5.2.1 adds a limit for a PATCH that adds a value already present: "Unless other operations change the resource, this operation SHALL NOT change the modify timestamp of the resource."

## Why it exists

A client that synchronises in steps asks for the resources whose `meta.lastModified` is later than its last run. If a new resource had no `lastModified`, that query would miss it, and the client would need a second query on `created`. The equality also carries a fact of its own: a client that sees two equal values knows that nobody has touched the resource since it was created.

## What non-compliance looks like

A service provider answers `POST /Users` with a `meta` that has `created` and no `lastModified`. The User does not match the filter `meta.lastModified gt` followed by the time of the last run, and it stays out of the client's copy until somebody edits it. Another service provider sets the two values from separate clock readings, 3 milliseconds apart. A client that uses equality to find untouched resources then reports every new User as modified.

## How ProtocolSoup tests it

`CreateUser` and `CreateGroup` in `storage.go` read the clock once and use that one value for both `created` and `lastModified`. `UpdateUser` and `UpdateGroup` keep the stored creation time and set `lastModified` to the time of the change.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and asserts that `meta.created` is present and that `meta.lastModified` is the identical string. It then retrieves the User and asserts that the body is byte for byte the one the creation returned, so the equality holds in a later GET as well. `TestMetaTimestampsAreDateTimes` creates a User and replaces it with PUT. It asserts that the two times are the same instant before the change, that `created` is unchanged after it, and that `lastModified` is then not earlier than `created`.

The captured passing exchange is `last-modified-equals-created`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The User has not been modified since it was created, and its `meta.lastModified` is the same value as its `meta.created`. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
