---
id: scims-030
name: A weak meta.version is prefixed with W/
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
  If a service provider provides "version" (entity-tag) for a representation
  and the generation of that entity-tag does not satisfy all of the
  characteristics of a strong validator (see Section 2.1 of [RFC7232]), then
  the origin server MUST mark the "version" (entity-tag) as weak by prefixing
  its opaque value with "W/" (case sensitive).
summary: A SCIM service provider whose entity-tag is not a strong validator marks meta.version as weak with the prefix W/.
aliases:
  - meta.version
  - weak ETag
  - W/ prefix
  - entity-tag
  - If-Match
---
## What this requires

RFC 7643 Section 3.1, on the `version` sub-attribute of `meta`: "If a service provider provides "version" (entity-tag) for a representation and the generation of that entity-tag does not satisfy all of the characteristics of a strong validator (see Section 2.1 of [RFC7232]), then the origin server MUST mark the "version" (entity-tag) as weak by prefixing its opaque value with "W/" (case sensitive)."

A strong validator changes whenever the bytes of the representation change. An entity-tag that does not promise this, such as a revision number that ignores derived attributes, is weak and has to say so. The prefix is an upper-case `W` and a slash, outside the quoted value: `W/"3"`, not `"W/3"` or `w/"3"`. Versioning itself is optional, but once a service provider offers it the same section ties the attribute to the header: "This value must be the same as the entity-tag (ETag) HTTP response header (see Sections 2.1 and 2.3 of [RFC7232])."

## Why it exists

HTTP software treats the two kinds of entity-tag differently. A strong one lets it assume that two responses are identical byte for byte. A weak one promises only that they are equivalent. An unmarked tag is read as strong, so a service provider that leaves out the prefix makes a promise it does not keep. SCIM expects weak tags to be common. RFC 7644 Section 3.14: "Service providers MAY support weak ETags as the preferred mechanism for performing conditional retrievals and ensuring that clients do not inadvertently overwrite each other's changes, respectively."

## What non-compliance looks like

A service provider raises a counter each time a User is written and returns `ETag: "3"`. The User is then added to a Group. Its `groups` attribute changes, the counter does not, and the two different bodies carry the same tag, which claims to be strong. A cache or client that trusts it treats them as identical. A tag written `w/"3"` fails in another way: a strict parser does not recognise the lower-case prefix and discards the tag.

## How ProtocolSoup tests it

`GenerateETag` in `resources.go` builds each version as `W/` followed by the resource's revision number in quotes. `storage.go` raises that number when the resource itself is written. A User's `groups` are derived from Group membership when the User is returned, so they can change while the number stays the same, and a strong tag would be wrong here. `writeResource` in `handlers.go` sends `meta.version` as the `ETag` header.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and asserts that the `ETag` header is present, that it equals `meta.version`, and that it begins with `W/"`.

The captured passing exchange is `weak-version`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The `meta.version` of the User the service provider returns begins with `W/`, and the `ETag` header of the response is the same weak entity-tag. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
