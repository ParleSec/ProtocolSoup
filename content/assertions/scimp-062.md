---
id: scimp-062
name: An add that changes nothing keeps the modify timestamp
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
normative_level: SHALL NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.2.1"]
assertion_text: >-
  Unless other operations change the resource, this operation SHALL NOT change
  the modify timestamp of the resource.
summary: A PATCH add whose value the resource already has leaves meta.lastModified as it was, unless another operation in the request changes the resource.
aliases:
  - meta.lastModified
  - PATCH add with no change
  - modify timestamp
  - add an existing group member
---
## What this requires

RFC 7644 Section 3.5.2.1 lists what an `add` operation does for each kind of target. The last item covers a value that is already there: "If the target location already contains the value specified, no changes SHOULD be made to the resource, and a success response SHOULD be returned." The statement follows it: "Unless other operations change the resource, this operation SHALL NOT change the modify timestamp of the resource."

The modify timestamp is `meta.lastModified`. RFC 7643 Section 3.1 defines it as "The most recent DateTime that the details of this resource were updated at the service provider." A service provider therefore has to compare the result of the PATCH with what it holds before it writes a new timestamp. If another operation in the same request does change the resource, the timestamp moves as usual.

## Why it exists

A provisioning client often sends an `add` without knowing whether the value is there, because it is repeating a request or reconciling a Group. Other clients read `meta.lastModified` to find what has changed since they last looked. If a repeated `add` moved the timestamp, each of them would fetch and process a resource whose attributes are the same as before, and the timestamp would record when a request arrived instead of when the resource was updated.

## What non-compliance looks like

A client sends a PATCH that adds a User to a Group the User already belongs to. The service provider answers 200 with the same members and a later `meta.lastModified`. A second client that filters on `meta.lastModified gt` its last run now gets the Group back, compares it with its own copy and finds no difference. When the first client repeats the PATCH on every run, the Group is reported as changed on every run.

## How ProtocolSoup tests it

`handlePatchUser` in `handlers.go` applies the operations to a copy of the stored User, in `patch.go`, and compares the two with `sameResource`. It calls `UpdateUser` in `storage.go`, which sets `meta.lastModified` and the version, only when they differ. `handlePatchGroup` does the same for a Group by comparing its members, `displayName` and `externalId`. `setAttribute` recognises a value of a multi-valued attribute that is already there and does not append it again.

`TestPatchThatChangesNothingLeavesTheVersion` retrieves a User and then sends two PATCH requests. The first adds the `title` the User has. The second adds a work email the User has. Each is answered 200. The test retrieves the User again and asserts that the whole of `meta`, including `lastModified` and `version`, is equal to what it was.

The captured passing exchange is `modify-timestamp-kept`. The conformance client created a Group with a User as its member. It sends a PATCH that adds the same member, and the `meta.lastModified` of the Group the service provider returns is the value it had before the PATCH. The token request and the requests that create and delete the resources are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
