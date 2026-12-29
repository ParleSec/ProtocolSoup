---
id: scims-012
name: Null, an empty array and an unassigned attribute are the same state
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
    sections: ["2.5"]
assertion_text: >-
  Unassigned attributes, the null value, or an empty array (in the case of a
  multi-valued attribute) SHALL be considered to be equivalent in "state".
summary: An attribute that is null, one that is an empty array and one that is absent all count as unassigned, and a service provider treats them alike.
aliases:
  - null value
  - empty array
  - unassigned attribute
  - clear an attribute with PUT
  - pr filter on null
---
## What this requires

RFC 7643 Section 2.5: "Unassigned attributes, the null value, or an empty array (in the case of a multi-valued attribute) SHALL be considered to be equivalent in "state"."

A client can therefore clear an attribute by sending `null`, or `[]` for a multi-valued one: "Assigning an attribute with the value "null" or an empty array (in the case of multi-valued attributes) has the effect of making the attribute "unassigned"." The service provider accepts either form as valid input, and an attribute cleared this way behaves in every later operation like one that was never set.

The response need not show it. "When a resource is expressed in JSON format, unassigned attributes, although they are defined in schema, MAY be omitted for compactness." A client may not read a difference into whether an attribute is absent, `null` or empty.

## Why it exists

JSON can express the lack of a value in three ways, and libraries differ in which they write. One leaves out an empty member, another writes `null`, a third writes `[]`. If the three meant different things, a User read from one implementation and written back through another would change its meaning on the way. The rule gives them one meaning. It also settles what a presence filter does: `title pr` cannot match a User whose `title` was sent as `null`.

## What non-compliance looks like

A client sends a User with `"title":null`. One service provider refuses it with 400 because `null` is not a string. Another stores the `null`, returns it, and lets `title pr` match, so a query for Users with a title returns people who have none. A client on the reading side compares its own `[]` with an absent `emails`, sees a difference, and sends the same update on every synchronisation.

## How ProtocolSoup tests it

`handleCreateUser` and `handleReplaceUser` in `handlers.go` decode the body into a structure in which `null` and an empty array leave the attribute without a value, and the response leaves such an attribute out. In a filter, `assigned` in `schema.go` decides whether a value counts, and it answers no for `null` and for an empty array.

`TestNullAndEmptyArrayAreUnassigned` creates a User with a null `nickName`, an empty `emails`, a `title` and one phone number. It asserts 201 and that `nickName` and `emails` are absent from the response. It then queries for the User: `nickName pr` and `emails pr` do not match and `title pr` does. A PUT with a null `title` and an empty `phoneNumbers` is answered 200. Both attributes are gone from the response, and neither `title pr` nor `phoneNumbers pr` matches any longer.

The captured passing exchange is `null-and-empty-array-are-unassigned`. The conformance client creates a User with POST whose `title` is `null` and whose `emails` is an empty array. The service provider answers 201, and the User it returns has neither attribute, as if they had not been sent. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider accepts, and no client request is refused under it.
