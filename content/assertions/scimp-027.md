---
id: scimp-027
name: A filter conforms to the filter ABNF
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
  SCIM filters MUST conform to the following ABNF [RFC5234] rules as specified
  below:
summary: A SCIM filter follows the ABNF of RFC 7644 Figure 1, and a filter that does not is answered with 400 invalidFilter.
aliases:
  - SCIM filter grammar
  - filter ABNF
  - SCIM filter syntax
  - invalidFilter
  - compValue
---
## What this requires

RFC 7644 Section 3.4.2.2 introduces Figure 1 with the words "SCIM filters MUST conform to the following ABNF [RFC5234] rules as specified below:" The figure defines the whole language. A filter is an attribute expression, a logical expression, a bracketed value path, or a group in round brackets with an optional `not` before it. An attribute expression is a path with `pr`, or a path, one of nine comparison operators and a value.

The value is where hand-written filters most often go wrong. The rules after the figure say that "the "compValue" (comparison value) rule is built on JSON Data Interchange format ABNF rules as specified in [RFC7159]", so a string takes double quotes, and `true`, `false`, `null` and numbers stand bare. Names and operators are looser: "Attribute names and attribute operators used in filters are case insensitive." Table 9 gives the answer to a filter outside the grammar, the `scimType` `invalidFilter`, whose description begins "The specified filter syntax was invalid (does not comply with Figure 1)".

## Why it exists

The filter is a small language inside one query parameter, written by one party and parsed by another. The grammar is the only thing they share. Without it, one service provider would take single quotes, another would take unquoted strings, and a client would need a dialect for each. A parser that recovers from a syntax error by guessing changes the set of matches without telling anyone.

## What non-compliance looks like

A client sends `(userName eq "a"`, with the closing bracket lost in string building. A lenient service provider closes the group itself. Another fails to parse the filter, drops it, and answers 200 with every User. The client treats the unfiltered list as its matches.

## How ProtocolSoup tests it

`ParseFilter` in `filter.go` splits the filter into tokens with `lexFilter` and parses them with a function for each level of the grammar. `lexFilter` holds the filter to the places where the grammar has a space. One space stands between an attribute path, an operator and a value, and on each side of `and` and `or`. It refuses a tab or a line break, two spaces in a row, a space at the start or the end, a space just inside a round or square bracket, a space before a square bracket, a closing bracket that runs into the next word, and a quoted value that runs into the word before or after it. It takes one space the grammar does not have, the one between `not` and its bracket, because the RFC's own examples are written with it. Any token left over is an error. `parseCompValue` reads the value as JSON and accepts only a string, a number, `true`, `false` or `null`. `newQuery` in `query.go` turns a parse error into 400 `invalidFilter`.

`TestInvalidFiltersAreRefused` in `query_test.go` sends thirty-four filters and asserts 400 `invalidFilter` for each. Twenty-two break the grammar. Nine of those are malformed expressions: an unknown operator, an unclosed string, an empty filter, a missing value, a missing operator, an unbalanced bracket, `not` without brackets, a value that is not JSON, and a sub-attribute after a value filter. The other thirteen are faults of spacing, among them an attribute name with a space in it, no space before or after a quoted value, no space before `and` or after `or`, a space just inside a bracket, two spaces in a row, a tab, and a line break. The other twelve parse. Ten of them are refused for the attribute's type, and two because a name in square brackets is no sub-attribute of the attribute before them. `TestFilterOperators` sends 37 valid filters and asserts 200 and the exact Users each one matches.

The captured passing exchange is `filter-of-the-grammar`. The conformance client, with an access token for the seeded SCIM client, queries for the User it created with a filter that uses grouping, the logical operators and `not`: `(title pr or userName pr) and not (active eq false)`. The service provider answers 200 with the User. The requests that create and delete the User are not recorded. There are two captured failing exchanges. In `unbalanced-bracket` the client sends a query whose filter opens a round bracket and does not close it, and the service provider answers 400 with the `scimType` `invalidFilter`. In `no-space-before-the-value` the filter is `userName eq"a"`, with no space between the operator and the value where the grammar puts one, and the answer is the same. In all three, the token request is not recorded and the access token is revoked afterwards.
