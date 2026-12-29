---
id: scimp-026
name: The expression in square brackets filters on sub-attributes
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
  The expression within square brackets ("[" and "]") MUST be a valid filter
  expression based upon sub-attributes of the parent attribute.
summary: The square brackets of a SCIM filter hold a valid filter expression on the sub-attributes of the attribute before them.
aliases:
  - valFilter
  - emails[type eq "work"]
  - sub-attribute filter
  - invalidFilter
---
## What this requires

The Behavior cell of the `[ ]` operator in Table 5 of RFC 7644 Section 3.4.2.2 says what goes between the brackets: "The expression within square brackets ("[" and "]") MUST be a valid filter expression based upon sub-attributes of the parent attribute." The cell adds: "Nested expressions MAY be used."

The ABNF of Figure 1 gives the shape. A `valuePath` is an attribute path, a left bracket, a `valFilter` and a right bracket. A `valFilter` is an attribute expression, a logical expression, or a group in round brackets with an optional `not`. The names inside are relative to the parent: in `emails[type eq "work"]`, `type` is the sub-attribute `emails.type`. It follows that the parent has to be a complex attribute. `userName` is a simple string with no sub-attributes, so nothing can validly stand in brackets after it. Table 9 gives the error for a filter that breaks the grammar: `invalidFilter`, for when "The specified filter syntax was invalid (does not comply with Figure 1), or the specified attribute and filter comparison combination is not supported."

## Why it exists

The brackets change what a name refers to. Outside them `value` would be an attribute of the resource; inside them it is a sub-attribute of whatever stands before the left bracket. If a service provider looked the inner names up on the resource instead, or accepted brackets where there is nothing to look inside, the client would get an answer to a question it did not ask.

## What non-compliance looks like

A client sends `userName[value eq "a"]` by mistake. The service provider drops the bracketed part, evaluates what is left as a presence test, and answers 200 with every User. The client believes it has a filtered list.

## How ProtocolSoup tests it

`parseAttrExpr` in `filter.go` parses the contents of the brackets with the same functions as the outer filter. It refuses a second pair of square brackets inside the first, and brackets that follow a sub-attribute. `checkFilter` in the same file returns an error when the parent is not a complex attribute. `checkValueFilter` looks each inner name up among the parent's sub-attributes only, and returns an error for a name the parent does not define. Either error becomes 400 `invalidFilter`, before any resource is read.

`TestInvalidFiltersAreRefused` in `query_test.go` sends `userName[value eq "a"]`, whose parent is a simple attribute, `emails[shoeSize eq "9"]`, whose inner name is no sub-attribute of `emails`, and `emails[name.givenName eq "Zed"]`, whose inner name is a path to another attribute of the User. It asserts 400 with the `scimType` `invalidFilter` for each. `TestFilterOperators` sends two bracketed filters on `type` and `value` of `emails`. One matches the single User it should, and the other, whose conditions no one email meets, matches none. Both are answered 200.

The captured passing exchange is `sub-attributes-in-brackets`. The conformance client, with an access token for the seeded SCIM client, queries for the User it created with a filter whose square brackets hold an expression on `type`, a sub-attribute of `emails`. The service provider answers 200 with the User. The requests that create and delete the User are not recorded. There are two captured failing exchanges. In `brackets-on-a-simple-attribute` the client sends a query whose filter puts square brackets after `userName`, which has no sub-attributes, and the service provider answers 400 with the `scimType` `invalidFilter`. In `attribute-that-is-no-sub-attribute` the square brackets after `emails` hold an expression on `shoeSize`, which is no sub-attribute of `emails`, and the answer is the same. In all three, the token request is not recorded and the access token is revoked afterwards.
