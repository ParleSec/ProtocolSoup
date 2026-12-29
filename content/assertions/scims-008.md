---
id: scims-008
name: At most one value of a multi-valued attribute is primary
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
    sections: ["2.4"]
assertion_text: >-
  primary A Boolean value indicating the 'primary' or preferred attribute
  value for this attribute, e.g., the preferred mailing address or the primary
  email address. The primary attribute value "true" MUST appear no more than
  once.
summary: A multi-valued attribute has at most one value whose primary is true, so a request that marks two values as primary is refused.
aliases:
  - primary
  - two primary emails
  - primary email address
  - invalidValue
  - multi-valued attribute
---
## What this requires

RFC 7643 Section 2.4 defines the sub-attribute `primary`: "A Boolean value indicating the 'primary' or preferred attribute value for this attribute, e.g., the preferred mailing address or the primary email address. The primary attribute value "true" MUST appear no more than once."

The limit applies to each multi-valued attribute on its own. A User may have one primary email and one primary phone number, and may also have none. A client that creates or replaces a resource marks no more than one value of each attribute, and a service provider never returns two.

A PATCH is handled differently, because the client changes part of an array it may not have in view. RFC 7644 Section 3.5.2: "For multi-valued attributes, a PATCH operation that sets a value's "primary" sub-attribute to "true" SHALL cause the server to automatically set "primary" to "false" for any other values in the array."

## Why it exists

`primary` answers one question: which of these values to use when only one is wanted. An application that sends a notice needs one address. RFC 7644 also relies on it, since a sort on a multi-valued attribute uses the primary value. With two primary values the question has no answer, and each consumer picks by its own rule, often the first in the array, whose order carries no such meaning. The same User is then reached at different addresses by different systems.

## What non-compliance looks like

A client sends a POST with a work email and a home email, both with `primary` set to `true`. A service provider that does not count answers 201 and returns both. One downstream application writes to the work address and another to the home address. A related fault occurs on PATCH: the service provider sets the new value's `primary` to `true` and leaves the old one as it was, and the resource now breaks the rule without any single request having done so.

## How ProtocolSoup tests it

`checkUserValues` in `values.go` counts the primary values of each multi-valued attribute a client can set, addresses included, and `onePrimaryValue` refuses a count above one with 400 `invalidValue`. For PATCH, `onePrimary` in `patch.go` sets `primary` to `false` on the other values when an operation makes one primary.

`TestPrimaryAppearsAtMostOnce` posts a User with two primary emails and one with two primary addresses, and asserts 400 `invalidValue` for both. It creates a User with one primary email, asserts 201, and then asserts that a PUT with two primary emails is refused in the same way. `TestPatchOperations` sets `primary` to `true` on a User's home email, where the work email was primary. It asserts 200 and that the home email is the only primary one of the three.

The captured passing exchange is `one-primary-email`. The conformance client creates a User with POST. The body has two emails, and one is primary. The service provider answers 201. The captured failing exchange is `two-primary-emails`. The conformance client sends a POST to `/Users` with two emails that are both primary. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
