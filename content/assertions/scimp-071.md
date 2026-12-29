---
id: scimp-071
name: A replace with a value filter replaces every matching value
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
  If the target location is a multi-valued attribute and a value selection
  ("valuePath") filter is specified that matches one or more values of the
  multi-valued attribute, then all matching record values SHALL be replaced.
summary: A PATCH replace whose value filter matches several values of a multi-valued attribute changes every one of them.
aliases:
  - valuePath
  - replace all matching emails
  - PATCH replace with a filter
  - emails type eq work
---
## What this requires

RFC 7644 Section 3.5.2.3: "If the target location is a multi-valued attribute and a value selection ("valuePath") filter is specified that matches one or more values of the multi-valued attribute, then all matching record values SHALL be replaced."

A `valuePath` is an attribute name followed by a filter in square brackets, such as `emails[type eq "work"]`. The service provider applies the operation to each value the filter selects, not to the first or the primary one. The next item in the section says the same of a path that goes on to a sub-attribute: "the matching sub-attribute of all matching records is replaced." A filter that matches nothing is a failure, with the `scimType` `noTarget`.

## Why it exists

Nothing in SCIM makes the `type` of an email unique, so a filter that a client expects to select one value can select two. The client may not know. If the service provider picked one of them, the result would depend on the order in which it stores the values, which the client cannot see or control. Changing every match makes the result a function of the request and the resource alone. A client that wants one value has to write a filter that selects one.

## What non-compliance looks like

A User has two work emails. A client replaces the `display` of `emails[type eq "work"]`. The service provider changes the first match and answers 200. The other keeps its old `display`, and the client, which was told that the operation succeeded, does not look. Another service provider answers 400 because the filter is ambiguous, although the RFC defines the outcome.

## How ProtocolSoup tests it

`setAttribute` in `patch.go` gets the positions of all matching values from `matching` and loops over them. With a sub-attribute in the path it sets that sub-attribute in each. Without one it puts a copy of the new value in place of each.

`TestPatchReplace` gives a User a second work email and, in the same PATCH, replaces `emails[type eq "work"].display`. It then retrieves the User and asserts that both work emails have the new `display` and that the home email has none. It also replaces a value whole, with the path `emails[type eq "work"]` on a User whose only email is of that type, and asserts that `emails` then holds the new value alone. `TestPatchOperations` does the same with the path `emails[type eq "other"]`, on a User who has one such email, and asserts that the third email has the new address. The case of several matches is therefore tested with a sub-attribute in the path.

The captured passing exchange is `every-matching-value-replaced`. The conformance client created a User with two work emails. It sends a PATCH that replaces the `display` of the emails whose `type` is `work`, and both emails of the User the service provider returns have the new `display`. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
