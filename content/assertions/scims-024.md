---
id: scims-024
name: The service provider never specifies externalId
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
  The value of the "externalId" attribute is always issued by the provisioning
  client and MUST NOT be specified by the service provider.
summary: The externalId of a SCIM resource comes from the provisioning client; the service provider never fills one in.
aliases:
  - externalId
  - who sets externalId
  - missing externalId
  - provisioning client identifier
---
## What this requires

RFC 7643 Section 3.1: "The value of the "externalId" attribute is always issued by the provisioning client and MUST NOT be specified by the service provider."

A service provider stores the `externalId` a client sends and returns it. When the client sends none, the resource has none. The service provider does not generate a value, copy its own `id` or the `userName` into the attribute, or put one on resources it creates for itself. An absent `externalId` is a normal state: "Each resource MAY include a non-empty "externalId" value." The attribute is case exact, so the value goes back in the case it came in.

## Why it exists

`externalId` is the client's key, kept at the service provider so that the client can find its own resources. The RFC describes it as "allowing the client to use a filter to locate the resource with an identifier from the provisioning domain". That works only if every value there came from the provisioning domain. A value the service provider made up looks the same as one a client issued. The client then matches a resource it never provisioned to a record in its directory, or decides that a resource is already linked when it is not.

## What non-compliance looks like

A client creates a User without an `externalId`. The service provider answers 201 with an `externalId` equal to the new `id`. A reconciliation job on the client's side reads the User, looks the value up among its own employee numbers, finds nobody, and treats the User as an orphan to be deactivated. The mirror fault is a service provider that seeds its own accounts with values such as `1` and `2`, which then match a client's filter for employee `1`.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` passes the User to `CreateUser` in `storage.go`, which replaces `id` and `meta` and leaves `externalId` as the client sent it. An empty value is left out of the JSON. `SeedDemoData`, also in `storage.go`, creates the demo Users and Groups with no `externalId`, because no provisioning client issued one.

`TestServiceProviderSpecifiesNoExternalId` checks three cases. It lists the Users of a freshly seeded store with `count=200` and fails if any carries an `externalId`. It creates a User without one and asserts that the response has no such attribute. It creates a User with `"externalId":"HR-7"` and asserts that the response has that value.

The captured passing exchange is `no-external-id-from-the-provider`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body has no `externalId`, and the User the service provider returns has none either. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
