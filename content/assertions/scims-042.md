---
id: scims-042
name: A groups value names the Group by its id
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
    sections: ["4.1.2"]
assertion_text: >-
  If the SCIM service provider exposes a "Group" resource, the "value"
  sub-attribute MUST be the "id", and the "$ref" sub-attribute must be the URI
  of the corresponding "Group" resources to which the user belongs.
summary: Each value of a User's groups attribute carries the id of a Group in value and the URI of that Group in $ref.
aliases:
  - groups.value
  - groups.$ref
  - User groups attribute
  - group membership id
---
## What this requires

RFC 7643 Section 4.1.2 says of the `groups` attribute of a User: "If the SCIM service provider exposes a "Group" resource, the "value" sub-attribute MUST be the "id", and the "$ref" sub-attribute must be the URI of the corresponding "Group" resources to which the user belongs."

A service provider that serves `/Groups` therefore fills two sub-attributes for each membership. `value` is the `id` it issued for the Group, not a name, an `externalId` or a directory path. `$ref` is the URI at which the Group is retrieved. A name for people to read can go in `display`, which Section 2.4 describes as "A human-readable name, primarily used for display purposes". The section also defines the types `direct` and `indirect` to say how the membership came about.

## Why it exists

A client that reads a User and wants to act on one of its groups has to get from the membership to the Group. The `id` is the identifier the service provider keeps stable, and it is what a membership change in the Group's `members` and a request to `/Groups/{id}` are built on. A display name does not serve: it can change, and two Groups can share one. If `value` could hold anything, each client would need its own rule for each service provider, and a renamed Group would look like a lost membership and a new one.

## What non-compliance looks like

A service provider returns a User whose `groups` value is `Tour Guides`. The client requests `/Groups/Tour%20Guides` and gets 404, or it falls back to a filter on `displayName` and may pick the wrong Group when two match. Another service provider returns the right `id` with a `$ref` that points to an internal host name. The client cannot follow the link, although the membership itself is correct.

## How ProtocolSoup tests it

`describeUser` in `handlers.go` completes every User before it is returned. It reads the memberships from storage with `GetUserGroups`, which gives the `id` and the display name of each Group. It then sets `$ref` to the Group's URI under `/scim/v2/Groups/` and `type` to `direct`. The attribute is computed from the membership of the Groups and is not stored with the User.

`TestUserGroupsNameTheGroupAndChangeThroughIt` retrieves a User who is a member of one Group. It asserts one `groups` value, whose `value` is the Group's `id`, whose `$ref` is the Group's URI and whose `display` is the Group's name. It then retrieves the Group and asserts that its `id` equals that `value`. `TestGroupMembership` adds a second User to the Group with a PATCH of the Group, retrieves that User, and asserts one `groups` value with the Group's `id` and the type `direct`.

The captured passing exchange is `groups-value-is-the-group-id`. The conformance client retrieves a User that it made a member of a Group. The one value of the User's `groups` attribute has the Group's `id` as its `value` and the Group's URI as its `$ref`. The token request and the requests that create and delete the User and the Group are not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
