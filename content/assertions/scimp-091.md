---
id: scimp-091
name: bulkId references in extensions are resolved the same way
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
  - rfc: RFC 7644
    sections: ["3.7.2"]
assertion_text: >-
  Extensions that include references to other resources MUST be handled in the
  same way by the service provider.
summary: A service provider resolves a bulkId reference inside a schema extension, such as the enterprise User's manager, as it does one in a core attribute.
aliases:
  - bulkId in manager
  - enterprise extension bulkId
  - manager.value
  - schema extension reference in bulk
---
## What this requires

RFC 7644 Section 3.7.2: "Extensions that include references to other resources MUST be handled in the same way by the service provider."

The same way means the rule stated earlier in the section: "The service provider MUST replace the string "bulkId:qwerty" with the permanent resource id once created." The RFC follows with an example in which one operation creates Alice and another creates Bob, whose enterprise extension has a `manager` with the `value` `bulkId:qwerty`. A service provider has to look for `bulkId` references in every attribute that can refer to a resource, including those under a schema extension URI, and replace them before it stores the resource.

## Why it exists

A reference in an extension is easy to miss. The core case is `members` of a Group, and a service provider that resolves only that attribute passes the common test. The `manager` attribute of the enterprise User is the usual way to describe a reporting line, and a client that loads a department in one job needs managers and their reports to refer to each other before any of them has an `id`. The rule also covers extensions a service provider defines for itself.

## What non-compliance looks like

A client creates a manager and a report in one bulk request. The service provider answers 201 for both and stores the report with a `manager.value` of `bulkId:lead`. Later reads return that string as if it were the `id` of a User. An approval process that follows `manager` to find who signs off a request finds nobody.

## How ProtocolSoup tests it

`runBulk` in `bulk.go` does not look at particular attributes. Its `resolve` function replaces every `bulkId:` reference in the text of the operation's `data`, so a reference under an extension URI is found in the same way as one in `members`. For circles, `withoutBulkReferences` walks nested objects and arrays, so it can also withhold a reference that sits in an extension.

`TestBulkResolvesReferencesInExtensions` creates a User whose enterprise extension has an `employeeNumber` and the manager `bulkId:lead`, and after it the User with the `bulkId` lead. It asserts 201 for both and, with a GET of the first, that `manager.value` is the `id` of the second and that `employeeNumber` is still 11250. `TestBulkResolvesCircularReferences` creates three Users who are each other's managers in a circle, asserts 201 for all three, and checks each `manager.value` with a GET.

The captured passing exchange is `bulk-id-in-an-extension`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a bulk request that creates two Users. The second names the first as its manager, in the enterprise User extension, by `bulkId`. Both operations have the status 201. The client then retrieves the second User, and the value of its manager is the `id` of the first. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider does, and no request a client sends is refused under it.
