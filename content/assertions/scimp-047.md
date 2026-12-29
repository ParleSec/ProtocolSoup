---
id: scimp-047
name: PUT ignores values given for readOnly attributes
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
    sections: ["3.5.1"]
assertion_text: >-
  readOnly Any values provided SHALL be ignored.
summary: A PUT may carry readOnly attributes such as id and meta. The service provider ignores the values and keeps its own.
aliases:
  - readOnly attributes in PUT
  - id in a PUT body
  - meta.created
  - groups is readOnly
---
## What this requires

RFC 7644 Section 3.5.1 lists what a service provider does with each mutability on a PUT. For `readOnly`: "readOnly Any values provided SHALL be ignored."

Ignored means neither applied nor refused. The service provider carries out the rest of the PUT, keeps its own value for the `readOnly` attribute and answers as it would have without it. The section expects such values to arrive: "As the operation's intent is to replace all attributes, SCIM clients MAY send all attributes, regardless of each attribute's mutability." For a User the `readOnly` attributes include `id`, `meta` and `groups`. PATCH treats the same attributes differently, because there an operation names its target, and one that targets a `readOnly` attribute is an error.

## Why it exists

The usual way to use PUT is to retrieve a resource, change one attribute and send the whole representation back. That representation has `id`, `meta` and `groups` in it. If the service provider refused `readOnly` values, each client would need to strip them, which means knowing the mutability of every attribute first. If it applied them, a client could rewrite an identifier or a creation time, or put a User in a Group by editing the User, and stale copies of these values would overwrite current ones.

## What non-compliance looks like

A client retrieves a User, changes the title and sends the representation back. The service provider answers 400 because the body contains `meta`, and the update never goes through. In the opposite fault the service provider stores the body as it came. A `groups` array from last week goes into the User, and the User now lists a Group whose `members` do not include it.

## How ProtocolSoup tests it

`handleReplaceUser` in `handlers.go` passes the decoded body to `UpdateUser` in `storage.go`. That function sets `id` from the request URI, discards `groups`, and builds `meta` again with the stored creation time, a new modification time and the next version. `UpdateGroup` does the same for the `id` and `meta` of a Group. The mutability of each attribute is declared in `schema.go` and `discovery.go`.

Two `readOnly` sub-attributes sit inside attributes a client may write, and they are handled in `handlers.go`. `checkUser` drops the value a PUT gives for the enterprise User extension's `manager.displayName`, and `describeUser` returns the manager's own `displayName` when `manager.value` is the `id` of a User here. `checkGroup` sets a Group member's `display` to the member User's `displayName`.

`TestReplacingAUserKeepsItsIdentityAndCreationTime` replaces a User with a PUT whose body has another `id` and a `groups` value. It asserts 200, the original `id`, the original `meta.created`, a `meta.version` of `W/"2"`, and no `groups` in the response. `TestReplaceTakesTheNewValuesAndIgnoresMeta` sends a PUT whose `meta` has times in 1999, a `version` of its own and a `resourceType` of `Group`. It asserts the original `meta.created`, a `meta.lastModified` that is not the client's, a `meta.version` of `W/"2"` and a `meta.resourceType` of `User`. `TestReadOnlySubAttributesAreIgnored` sends a PUT with a `manager.displayName` and one with a Group member's `display`, both made up by the client. It asserts 200 and the `displayName` of the User referred to, in the response and in a later GET, and the same for a PATCH that sends such a value.

The captured passing exchange is `put-ignores-read-only-values`. The conformance client replaces a User it created with a PUT whose body gives another `id` and another `meta.created`. Both are `readOnly`: the service provider answers 200, and the User it returns has the `id` and the creation time it had. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
