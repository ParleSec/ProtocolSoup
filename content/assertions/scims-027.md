---
id: scims-027
name: meta.created is a DateTime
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
  created The "DateTime" that the resource was added to the service provider.
  This attribute MUST be a DateTime.
summary: The meta.created attribute is a DateTime with both a date and a time, set when the resource is added to the service provider.
aliases:
  - meta.created
  - xsd:dateTime
  - SCIM DateTime format
  - creation timestamp
---
## What this requires

RFC 7643 Section 3.1 defines the `created` sub-attribute of `meta`: "created The "DateTime" that the resource was added to the service provider. This attribute MUST be a DateTime."

DateTime is one of the SCIM data types, and Section 2.3.5 defines it: "The attribute value MUST be encoded as a valid xsd:dateTime as specified in Section 3.3.7 of [XML-Schema] and MUST include both a date and a time." The section's example is `2008-01-23T04:56:22Z`. In JSON the value is a string. A number of seconds, a date on its own, or a date and time separated by a space is not a DateTime. The value names the moment the resource was added to this service provider, so later changes do not move it.

## Why it exists

Clients compare these values. They sort by `meta.created`, and they filter on it to find what was added since their last run. RFC 7644 Section 3.4.2.2 makes a filter on a DateTime a chronological comparison, which needs a value that both sides parse to the same instant. A format each service provider picked for itself would need a parser for each, and an ambiguous one, such as a day and month in local order, would parse without error to the wrong day.

## What non-compliance looks like

A service provider returns `"created":1323480000`, or `"created":"09/12/2011"`. A client with a strict DateTime parser rejects the whole User. A lenient client guesses at the second value and is wrong by months. A service provider that returns the time of the last write as `created` sends well-formed values, yet each edited User shows up as newly added.

## How ProtocolSoup tests it

`CreateUser` and `CreateGroup` in `storage.go` take the current time in UTC once and store it as `created`. The `Meta` type in `resources.go` holds it as a Go time value, whose JSON form is an RFC 3339 string with a date, a time and a `Z`. `UpdateUser` reads the stored creation time back at the precision it was first returned with, so a replacement does not alter it.

`TestMetaTimestampsAreDateTimes` creates a User, then replaces it with PUT. It takes `meta.created` and `meta.lastModified` from both responses and checks each of the four values twice: it must parse as an RFC 3339 time, and it must match a pattern that requires a four-digit year, a full date, the letter `T`, hours, minutes and seconds, and a `Z` or a numeric offset. It also asserts that `created` is the same instant before and after the PUT.

The captured passing exchange is `created-is-a-date-time`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The `meta.created` of the User the service provider returns is a DateTime. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
