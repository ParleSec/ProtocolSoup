---
id: scims-002
name: A DateTime value is an xsd:dateTime with a date and a time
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
    sections: ["2.3.5"]
assertion_text: >-
  The attribute value MUST be encoded as a valid xsd:dateTime as specified in
  Section 3.3.7 of [XML-Schema] and MUST include both a date and a time.
summary: A SCIM DateTime value is a valid xsd:dateTime string that carries both a date and a time, such as the values of meta.created and meta.lastModified.
aliases:
  - xsd:dateTime
  - meta.created
  - meta.lastModified
  - SCIM timestamp format
  - dateTime attribute
---
## What this requires

RFC 7643 Section 2.3.5: "The attribute value MUST be encoded as a valid xsd:dateTime as specified in Section 3.3.7 of [XML-Schema] and MUST include both a date and a time."

The section's own example is "2008-01-23T04:56:22Z". A date alone is not a DateTime value, and neither is a number of seconds. In JSON the value is a string: "Values represented in JSON format MUST conform to the XML constraints above and are represented as a JSON string per Section 7 of [RFC7159]." In a User or a Group the rule applies to `meta.created` and `meta.lastModified`, which the service provider assigns. Section 3.1 says of `created`: "This attribute MUST be a DateTime."

## Why it exists

JSON has no date type, so an unqualified timestamp could be a number, a local format or a date without a time. A provisioning client uses `meta.lastModified` to decide what changed since its last run, and RFC 7644 compares such values by time in a filter: "for DateTime types, it is a chronological comparison". Both need one encoding that every implementation parses the same way. A value with no time of day cannot order two changes made on the same day.

## What non-compliance looks like

A service provider returns `meta.lastModified` as `1767225600`, as `01/01/2026 00:00`, or as `2026-01-01`. A client with an xsd:dateTime parser rejects the first two and may stop its synchronisation there. With the third it has to assume a time. If it assumes midnight, it treats a resource changed in the afternoon as older than its own noon checkpoint and never fetches the change.

## How ProtocolSoup tests it

`CreateUser` and `UpdateUser` in `storage.go` set `Created` and `LastModified` in the `Meta` structure of `resources.go` from the current time in UTC. An update keeps the creation time the store holds. The JSON encoder writes each value as a string with a date, a time and a zone. `CreateGroup` sets them the same way for a Group.

`TestMetaTimestampsAreDateTimes` creates a User with POST and replaces it with PUT. It checks `meta.created` and `meta.lastModified` in both responses, four values in all. Each has to parse as a timestamp and match a pattern of date, `T`, time and time zone, which is stricter than the quoted sentence, since that asks for no zone. The test also asserts that the two values are equal on creation, that `created` is the same after the replacement, and that the new `lastModified` is not earlier than the creation time.

The captured passing exchange is `timestamps-are-date-times`. The conformance client creates a User with POST. The `meta.created` and `meta.lastModified` of the User the service provider returns each carry a date, a time and a time zone. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
