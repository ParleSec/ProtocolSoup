---
id: scims-009
name: A value sent without primary is not primary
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
  - rfc: RFC 7643
    sections: ["2.4"]
assertion_text: >-
  If not specified, the value of "primary" SHALL be assumed to be "false".
summary: A value of a multi-valued attribute that carries no primary sub-attribute is treated as if its primary were false.
aliases:
  - primary eq false
  - default value of primary
  - missing primary sub-attribute
  - emails[primary eq false]
---
## What this requires

RFC 7643 Section 2.4, on the sub-attribute `primary`: "If not specified, the value of "primary" SHALL be assumed to be "false"."

A client may leave `primary` out of an email, a phone number or any other value of a multi-valued attribute. The service provider then acts as if the client had written `false`. The same holds for a client that reads a response: a value with no `primary` is not the primary one, and the absence is no sign of an error.

The default shows most clearly in a filter. `emails[type eq "work" and primary eq false]` has to match a work email that was sent with no `primary`, because its value is `false` by definition.

## Why it exists

An absent attribute normally has no value in SCIM, and a filter that compares it with `eq` finds nothing. `primary` would then have three states: true, false and unknown. A client that searched for the values that are not primary would miss every value whose sender left the member out, and the result would depend on how the sender's library writes a Boolean that is false. Fixing the default gives the attribute two states, and both spellings of a non-primary value mean the same.

## What non-compliance looks like

A client creates a User with one work email and no `primary`. It then sends a query with the filter `emails[primary eq false]`. A service provider that compares only stored members finds no `primary` to compare and returns a `totalResults` of 0. The client concludes that the User has no secondary address. The opposite fault is a service provider that promotes the only email to primary on its own and returns `true` for a value the client never marked.

## How ProtocolSoup tests it

`defaulted` in `schema.go` supplies `false` for a `primary` that a value does not carry. `matchValue` in `filter.go` uses it for a filter in square brackets, and `subLeaves` in `schema.go` uses it for a path such as `emails.primary`. In a response, a value that is not primary has no `primary` member, whether the client wrote `false` or left it out.

`TestUnspecifiedPrimaryIsFalse` queries three Users the test creates. One has a primary work email and a home email with no `primary`, and another has a work email with no `primary`. The test asserts that `emails[type eq "home" and primary eq false]` returns only the first, that the same filter with the type `work` returns only the second, and that `emails[type eq "work" and primary eq true]` returns only the first.

The captured passing exchange is `unspecified-primary-is-false`. The conformance client queries the Users it created for one whose email has `primary` equal to `false`. The User was created with an email that names no `primary`, and the query returns it. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange, because the requirement describes how the service provider reads a value, and no client request is refused under it.
