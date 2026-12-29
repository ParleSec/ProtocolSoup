---
id: scimp-029
name: A filter on a complex attribute names a sub-attribute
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
  - rfc: RFC 7644
    sections: ["3.4.2.2"]
assertion_text: >-
  For complex attributes, a fully qualified sub-attribute MUST be specified
  using standard attribute notation (Section 3.10).
summary: A filter on a complex attribute names the sub-attribute it compares, in dot notation such as name.familyName.
aliases:
  - name.familyName
  - name.givenName filter
  - filter on a sub-attribute
  - standard attribute notation
  - invalidFilter
---
## What this requires

RFC 7644 Section 3.4.2.2: "For complex attributes, a fully qualified sub-attribute MUST be specified using standard attribute notation (Section 3.10)." The section follows it with an example: "To filter by first name, the parameter value is "name.givenName"."

Section 3.10 defines the notation: "Complex attributes' sub-attributes are referenced via nested dot ('.') notation, i.e., {urn}:{Attribute name}.{Sub-Attribute name}." The URN may be left out for a core attribute: "Clients MAY omit core schema attribute URN prefixes but SHOULD fully qualify extended attributes with the associated schema extension URN to avoid naming conflicts." So `name.familyName eq "Jensen"` is a comparison a service provider can evaluate, and `name eq "Jensen"` is not. The rule concerns comparisons. The presence operator `pr` can be applied to a complex attribute as a whole, because Table 3 defines a match for one that "contains a non-empty node for complex attributes".

## Why it exists

A complex attribute has several components and no single value to compare. `name` holds `familyName`, `givenName`, `formatted` and others. If a filter could compare `name` with a string, each service provider would choose the component: the formatted name on one, any component on another. The same filter would find a person on one system and miss them on the next.

## What non-compliance looks like

A client sends `name eq "Jensen"`. A service provider compares the string with the JSON object, finds them unequal, and answers 200 with `totalResults` 0. The client concludes that the User does not exist and creates a duplicate. Another service provider refuses `name.familyName eq "Jensen"` because it treats the dotted path as one unknown attribute name.

## How ProtocolSoup tests it

`parseAttrPath` in `filter.go` splits a path into an optional schema URI, an attribute name and an optional sub-attribute, and the attribute definitions decide what the path selects. `checkComparison` refuses a comparison with a complex attribute that is named alone, with a detail that asks for one of its sub-attributes. A multi-valued attribute that has a `value` sub-attribute, such as `emails`, is compared by that sub-attribute when it is named alone, as in the RFC's own example `emails co "example.com"`.

`TestFilterOperators` in `query_test.go` sends `name.familyName eq "alpha"` and gets the one matching User. It does the same with the full path `urn:ietf:params:scim:schemas:core:2.0:User:name.familyName`, compared with `Bravo`. It also checks `pr` on `name.givenName` and on `name`. `TestInvalidFiltersAreRefused` sends `name eq "Alpha"` and asserts 400 with the `scimType` `invalidFilter`.

The captured passing exchange is `sub-attribute-of-a-complex-attribute`. The conformance client, with an access token for the seeded SCIM client, queries for the User it created by `name.familyName`, a sub-attribute of the complex attribute `name`. The service provider answers 200 with the User. The requests that create and delete the User are not recorded. The captured failing exchange is `complex-attribute-compared`. The client sends a query whose filter compares the complex attribute `name` with a string and names no sub-attribute, and the service provider answers 400 with the `scimType` `invalidFilter`. In both, the token request is not recorded and the access token is revoked afterwards.
