---
id: scimp-072
name: A replace whose filter matches nothing is answered with noTarget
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
  If the target location is a multi-valued attribute for which a value
  selection filter ("valuePath") has been supplied and no record match was
  made, the service provider SHALL indicate failure by returning HTTP status
  code 400 and a "scimType" error code of "noTarget".
summary: A PATCH replace whose value filter selects no value fails with HTTP 400 and the scimType noTarget.
aliases:
  - noTarget
  - PATCH filter matches nothing
  - valuePath with no match
  - 400 on PATCH replace
---
## What this requires

RFC 7644 Section 3.5.2.3: "If the target location is a multi-valued attribute for which a value selection filter ("valuePath") has been supplied and no record match was made, the service provider SHALL indicate failure by returning HTTP status code 400 and a "scimType" error code of "noTarget"."

The path is well formed and the attribute exists in the schema, but the filter selects none of the values on this resource. Table 9 defines the keyword in the same terms: "The specified "path" did not yield an attribute or attribute value that could be operated on." The whole request fails with it, since Section 3.5.2 treats a PATCH as atomic: "If a single operation encounters an error condition, the original SCIM resource MUST be restored, and a failure status SHALL be returned."

## Why it exists

The same section turns a `replace` of an attribute with no value into an `add`. That cannot work for a filter. `emails[type eq "pager"]` describes a value to look for and does not say what a new one should contain, so a service provider that created one would be guessing. Failing with a keyword of its own lets the client tell this case from a malformed path, which is `invalidPath`, and send an `add` with a complete value instead.

## What non-compliance looks like

A client replaces `emails[type eq "work"].value` on a User who has no work email. The service provider answers 200 and changes nothing, and the client records the new address as stored. Another adds an email that has a `value` and no `type`, which the same filter will not find next time. A third answers 400 with no `scimType`, and the client cannot tell whether to correct its path or to add the value.

## How ProtocolSoup tests it

`setAttribute` in `patch.go` returns `ErrNoTarget` when `matching` finds no value for the filter, both for a path that ends at the filter and for one that goes on to a sub-attribute. `ErrNoTarget` in `errors.go` is a 400 with the `scimType` `noTarget`. The operations run on a copy of the resource, and the handler stores the copy only when all of them have succeeded.

`TestPatchIsAtomic` sends a PATCH with two operations to a User with a work email and a home email. The first replaces `displayName`. The second replaces `emails[type eq "pager"].value`, which matches nothing. The test asserts 400 `noTarget`, then retrieves the User and asserts that it is equal to what it was before, so the change to `displayName` was not kept.

The captured failing exchange is `filter-that-matches-no-value`. The conformance client created a User with a work email and a home email. It sends a PATCH that replaces the `value` of the emails whose `type` is `pager`. No value matches, and the service provider answers 400 with the `scimType` `noTarget`. The token request and the requests that create and delete the User are not recorded. There is no captured passing exchange: the requirement constrains the answer to a request the service provider refuses, so every exchange that shows it is a refusal.
