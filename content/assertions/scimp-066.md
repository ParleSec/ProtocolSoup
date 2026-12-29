---
id: scimp-066
name: A remove with a sub-attribute filter removes the matching records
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
    sections: ["3.5.2.2"]
assertion_text: >-
  If the target location is a complex multi-valued attribute and a complex
  filter is specified based on the attribute's sub-attributes, the matching
  records are removed. Sub-attributes whose values have been removed SHALL be
  considered unassigned. If the complex multi-valued attribute has no
  remaining records, the attribute SHALL be considered unassigned.
summary: A PATCH remove with a filter on a sub-attribute such as type removes the matching records and leaves the others in place.
aliases:
  - remove the work email
  - PATCH remove by type
  - complex multi-valued attribute filter
  - sub-attribute filter
---
## What this requires

RFC 7644 Section 3.5.2.2: "If the target location is a complex multi-valued attribute and a complex filter is specified based on the attribute's sub-attributes, the matching records are removed. Sub-attributes whose values have been removed SHALL be considered unassigned. If the complex multi-valued attribute has no remaining records, the attribute SHALL be considered unassigned."

A record is one value of an attribute such as `emails` or `addresses`, with its own `type`, `value` and `primary`. The filter may test any of those sub-attributes, and may combine them: the RFC's example is `emails[type eq "work" and value ew "example.com"]`. The service provider removes each record the filter selects, whole. If none is left, the attribute itself has no value.

## Why it exists

A client often knows which kind of value it owns and not what the value is. An HR system that manages work addresses has to be able to remove the work email without knowing the address on record and without touching the home email the User entered. The rule makes the record the unit of removal. Taking away only the sub-attribute named in the filter would leave an address with no `type`, which no later filter on `type` could find.

## What non-compliance looks like

A client removes `emails[type eq "work"]` from a User with a work email and a home email. One service provider deletes the `type` of the matching record and keeps its address, so the address stays on the User with no label. Another removes both records. Another answers 200 and removes only the first match when the User has two work emails, and the client believes both are gone.

## How ProtocolSoup tests it

`removeAttribute` in `patch.go` has `matching` test the filter against each record. A path that ends at the filter drops every selected record. A path that goes on to a sub-attribute removes that sub-attribute from each selected record, and drops a record left with nothing. If no record remains, the attribute is deleted. A filter that selects no record changes nothing, and the answer is 200.

`TestPatchRemove` removes `emails[type eq "home"]` from a User with a work email and a home email, and asserts 200 and that one email is left, of type `work`. `TestPatchOperations` removes `emails[type eq "other"]` from a User with three emails and asserts that two are left. It later removes `emails[value co "@"]`, which selects both of them, and asserts that the returned User has no `emails`. The tests remove whole records; neither uses a path that goes on to a sub-attribute.

The captured passing exchange is `records-matched-by-a-sub-attribute-removed`. The conformance client created a User with a work email and a home email. It sends a PATCH that removes the emails whose `type` is `work`, and the User the service provider returns has the home email only. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the registry reads the requirement as saying what the service provider does, with no request refused under it.
