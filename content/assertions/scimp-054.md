---
id: scimp-054
name: Setting primary on one value clears it on the others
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
    sections: ["3.5.2"]
assertion_text: >-
  For multi-valued attributes, a PATCH operation that sets a value's "primary"
  sub-attribute to "true" SHALL cause the server to automatically set
  "primary" to "false" for any other values in the array.
summary: When a PATCH makes one value of a multi-valued attribute primary, the service provider sets primary to false on the others.
aliases:
  - primary email
  - primary true
  - change the primary value with PATCH
  - multi-valued attribute primary
---
## What this requires

RFC 7644 Section 3.5.2: "For multi-valued attributes, a PATCH operation that sets a value's "primary" sub-attribute to "true" SHALL cause the server to automatically set "primary" to "false" for any other values in the array."

The client sends one operation, for the value it wants as primary. The service provider does the other half. This follows from a limit in RFC 7643 Section 2.4: "The primary attribute value "true" MUST appear no more than once." The same section says how to read a value with no `primary`: "If not specified, the value of "primary" SHALL be assumed to be "false"." A response may therefore leave the sub-attribute out of the values that lost it.

## Why it exists

Without the rule, moving `primary` takes two operations, and the client has to know which value holds it now. A client that did not know would have to retrieve the User first, and another client could change it in between. Leaving out the second operation would produce two primary values, which RFC 7643 does not allow. With the rule, one operation is enough, and it gives the same result whatever the array held before.

## What non-compliance looks like

A User has a work address marked primary. The client sends a `replace` of `emails[type eq "home"].primary` with `true`. The service provider sets it and leaves the work address alone, so the response has two values with `primary` true. A system that reads the User picks whichever comes first, and password resets or notices go to the address the person has just moved away from. Another service provider refuses the operation, because the result would have two primary values, and leaves the client to clear the old one itself.

## How ProtocolSoup tests it

`onePrimary` in `patch.go` runs after each `add` or `replace` on a multi-valued attribute. When a value the operation wrote has `primary` true, it sets `primary` to false on every other value that had it true. The JSON of the response leaves `primary` out when it is false.

`TestPatchOperations` works on a User whose work address is primary and who also has a home address and one of the type `other`. It sends a `replace` of `emails[type eq "home"].primary` with `true` and asserts 200. It then compares all three values in the response: the home address is primary, and the other two are not.

The captured passing exchange is `one-primary-after-a-patch`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created a User whose work email is primary. It sends a PATCH that sets `primary` to true on the home email. In the User the service provider returns, the home email is primary and the work email is not. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
