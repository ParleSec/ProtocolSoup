---
id: scims-011
name: A type and value pair is returned once per attribute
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
normative_level: SHOULD NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["2.4"]
assertion_text: >-
  Service providers MAY return element objects with the same "value"
  sub-attribute more than once with a different "type" sub-attribute (e.g.,
  the same email address may be used for work and home) but SHOULD NOT return
  the same (type, value) combination more than once per attribute, as this
  complicates processing by the client.
summary: A service provider returns the same combination of type and value only once in a multi-valued attribute, even when a client sent it twice.
aliases:
  - duplicate email
  - repeated type and value
  - duplicate values in a multi-valued attribute
  - same email for work and home
---
## What this requires

RFC 7643 Section 2.4: "Service providers MAY return element objects with the same "value" sub-attribute more than once with a different "type" sub-attribute (e.g., the same email address may be used for work and home) but SHOULD NOT return the same (type, value) combination more than once per attribute, as this complicates processing by the client."

The unit of comparison is the pair. One address listed as `work` and again as `home` is two entries and both may be returned. The same address listed twice as `work` is one entry, and a service provider returns it once. The sentence speaks of what is returned, so it does not tell a service provider to refuse a request that repeats a pair. It can accept the request and keep one of the two.

## Why it exists

The RFC gives the reason in the sentence itself: "as this complicates processing by the client". A client that updates or removes one value addresses it with a filter such as `emails[type eq "work"]`. With two identical entries the filter selects both, and the client cannot address one of them. A client that keeps its own copy keyed by type and value has two entries for one key. Repeats also tend to accumulate, since a client that adds a value it believes is missing adds another copy on each run.

## What non-compliance looks like

A client retries a PATCH that adds a work email after a timeout, although the first attempt succeeded. A service provider that appends without looking now returns the address twice as `work`. A second client imports the User into a table with a unique key on type and value, and its import fails on the duplicate. A third counts the User's addresses and reports two.

## How ProtocolSoup tests it

`withoutRepeats` in `values.go` drops a value whose type and value repeat an earlier one. It keeps the first and makes it primary if any of the repeats was. `checkUserValues` applies it to every multi-valued attribute of a User with a `value` that a client can set, before the User is stored. For PATCH, `indexOfValue` in `patch.go` finds a value that is already there, so that an `add` updates it and appends nothing.

`TestSameTypeAndValueIsReturnedOnce` posts one address three times: as `work`, as `home`, and as `work` again with `primary` set to `true`. It asserts 201 and exactly two emails, a primary `work` value and a `home` value. `TestPatchThatChangesNothingLeavesTheVersion` adds a `title` and a work email that the User already has. It asserts 200 for both operations, and that the User's `meta`, with its version and modification time, is the same afterwards.

The captured passing exchange is `repeated-value-returned-once`. The conformance client creates a User with POST. The body lists the same work email twice. The User the service provider returns has it once. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
