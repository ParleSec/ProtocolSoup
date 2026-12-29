---
id: scimp-023
name: A filter holds at least one valid expression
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
  The filter parameter MUST contain at least one valid expression (see Table
  3). Each expression MUST contain an attribute name followed by an attribute
  operator and optional value.
summary: A SCIM filter holds at least one expression, an attribute name followed by an operator and, for every operator but pr, a value.
aliases:
  - invalidFilter
  - empty filter
  - filter expression syntax
  - attribute operator
  - pr operator
---
## What this requires

RFC 7644 Section 3.4.2.2: "The filter parameter MUST contain at least one valid expression (see Table 3). Each expression MUST contain an attribute name followed by an attribute operator and optional value."

Table 3 lists the operators. The value is optional only in the sense that one operator, `pr`, takes none. The ABNF in Figure 1 makes this exact: an expression is an attribute path followed by `pr`, or an attribute path, a comparison operator and a value. So `title pr` is the shortest kind of filter there is, and `userName`, `userName eq` and an empty string are not filters. Table 9 gives the answer to those, a 400 with the `scimType` `invalidFilter`, for when "The specified filter syntax was invalid (does not comply with Figure 1), or the specified attribute and filter comparison combination is not supported."

## Why it exists

An incomplete filter usually comes from a client that built the string from a variable that was empty. The service provider could guess what was meant, but the guesses differ widely. An empty filter could stand for everything or for nothing, and a bare `userName` for a presence test or for a mistake. The client would get a list either way and could not tell which guess was made. A refusal shows the fault at the request that has it.

## What non-compliance looks like

A client sends `GET /Users?filter=` because the name it wanted to search for was missing. The service provider takes the empty string as no filter and returns every User with 200, and the client acts on the first of them. Another service provider reads `filter=userName` as `userName pr`, which is true for every User, with the same effect.

## How ProtocolSoup tests it

`ParseFilter` in `filter.go` refuses an empty filter. `parseAttrExpr` reads an attribute path, then an operator, then, for every operator but `pr`, a value, and reports an error at the first part that is missing or malformed. `newQuery` in `query.go` turns that error into 400 `invalidFilter`. A `filter` parameter that is present and empty is refused, while a request without the parameter is a query with no filter.

`TestInvalidFiltersAreRefused` sends 16 filters to `/Users` and asserts 400, a `scimType` of `invalidFilter` and a `status` of `400` for each. Among them are an empty filter, `userName` with no operator, `userName eq` with no value, an unknown operator, a string that is not closed and an unbalanced bracket. `TestFilterOperators` sends 37 valid filters, from a single expression such as `shoeSize pr` to grouped ones, and asserts 200 and the expected Users for each.

The captured passing exchange is `one-expression`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries with a filter of one expression, an attribute name, an operator and a value: the `userName` of the User it created. The service provider answers 200 with the User. The token request, the set-up and the clean-up are not recorded. The captured failing exchange is `expression-without-an-operator`. The same kind of client sends a query whose filter is an attribute name and nothing else, and the service provider answers 400 with the `scimType` `invalidFilter`. The token request is not recorded.
