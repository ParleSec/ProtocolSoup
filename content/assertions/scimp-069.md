---
id: scimp-069
name: A replace of an attribute with no value is an add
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
    sections: ["3.5.2.3"]
assertion_text: >-
  If the target location path specifies an attribute that does not exist, the
  service provider SHALL treat the operation as an "add".
summary: A PATCH replace on an attribute that has no value sets the attribute, as an add would, instead of failing.
aliases:
  - replace an unassigned attribute
  - PATCH replace as add
  - replace a missing attribute
  - noTarget on replace
---
## What this requires

RFC 7644 Section 3.5.2.3: "If the target location path specifies an attribute that does not exist, the service provider SHALL treat the operation as an "add"."

Not existing here means having no value on this resource. Section 3.5.2.1 spells that out for `add`: "If the target location specifies an attribute that does not exist (has no value), the attribute is added with the new value." So a `replace` of `title` on a User with no title gives the User that title and succeeds. A path that names no attribute of the schema is another matter: Section 3.5.2 requires each operation to be compatible with the schema and gives one that is not an error response.

## Why it exists

SCIM PATCH is based on JSON Patch (RFC 6902), where the target of a `replace` has to exist. A provisioning client usually knows the value an attribute should have and not whether the service provider already holds one. Without this rule it would have to read the resource before every PATCH to choose between `add` and `replace`, and another client could change the answer between the two requests. With it, `replace` is a safe way to set a single-valued attribute.

## What non-compliance looks like

A client sends a PATCH that replaces the `title` of a User who has none. The service provider answers 400 with `noTarget`. Because a PATCH is atomic, every other operation in the request is lost with it. The client either gives up on the User or falls back to PUT and overwrites attributes it did not mean to touch. Another service provider answers 200 and leaves the title unset, which the client discovers only by reading the User again.

## How ProtocolSoup tests it

`setAttribute` in `patch.go` performs both `add` and `replace`. It writes the value whether or not there is one to replace, and creates a complex attribute such as `name` when a path to one of its sub-attributes finds none. A path to a sub-attribute of a multi-valued attribute that has no value, such as `ims.type`, adds one value with that sub-attribute. The two operations differ only for a multi-valued attribute named as a whole, where `add` appends and `replace` sets the list. A path that names no attribute of the resource type is answered 400 `invalidPath`, and one whose value filter matches nothing is answered 400 `noTarget`.

`TestPatchReplace` sends one PATCH with two `replace` operations to a User who has neither target: `nickName`, and `name.givenName` where the User has no `name` at all. It asserts 200, then retrieves the User and asserts that `nickName` has the value sent and that `name` holds the `givenName` alone. At its end the test replaces `ims.type` on the same User, who has no `ims`, and asserts 200 and an `ims` with one value that has only the `type` sent.

The captured passing exchange is `replace-of-an-unassigned-attribute`. The conformance client created a User with no `title`. It sends a PATCH that replaces the title, the service provider treats the operation as an `add`, and the User it returns has the title. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
