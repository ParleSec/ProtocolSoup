---
id: scimp-028
name: Filters are evaluated in the stated order of precedence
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
  Filters MUST be evaluated using the following order of operations, in order
  of precedence: 1. Grouping operators 2. Logical operators - where "not"
  takes precedence over "and", which takes precedence over "or" 3. Attribute
  operators
summary: A SCIM filter is evaluated with grouping first, then not before and before or, so a or b and c means a or (b and c).
aliases:
  - SCIM filter operator precedence
  - and before or
  - not operator in a filter
  - grouping operators
---
## What this requires

RFC 7644 Section 3.4.2.2 sets the order: "Filters MUST be evaluated using the following order of operations, in order of precedence: 1. Grouping operators 2. Logical operators - where "not" takes precedence over "and", which takes precedence over "or" 3. Attribute operators"

For a filter without brackets, `a or b and c` means `a or (b and c)`. A client that wants the other reading writes the brackets, as Table 5 says: "Boolean expressions MAY be grouped using parentheses to change the standard order of operations, i.e., to evaluate logical "or" operators before logical "and" operators."

The third item needs care. An attribute expression such as `title pr` is what a logical operator works on, so its result has to be known before `and` or `or` can be applied. ProtocolSoup's parser takes each attribute expression as an operand of the logical operators. Erratum 4670 to RFC 7644, held for document update, proposes listing the attribute operators before the logical operators.

## Why it exists

The ABNF of Figure 1 does not settle the order. It defines a logical expression as a filter, `and` or `or`, and another filter, so `a or b and c` can be derived in two ways. Both derivations are valid and they select different resources. The list gives every client and service provider the same one.

## What non-compliance looks like

A service provider evaluates strictly from left to right. A client sends `userType eq "Contractor" or userType eq "Intern" and active eq false`, meaning every contractor and also the inactive interns. The service provider computes `(Contractor or Intern) and inactive` and leaves the active contractors out. The response is a well-formed 200, so nothing tells the client that Users are missing.

## How ProtocolSoup tests it

`filter.go` builds the order into the parser. `parseOr` calls `parseAnd` for each side, `parseAnd` calls `parseUnary`, and `parseUnary` handles `not` and round brackets before it falls through to `parseAttrExpr`. `evalFilter` then evaluates the tree that results.

`TestFilterOperators` in `query_test.go` covers the three rules. The filter `userName eq "q.alpha@example.com" or userName eq "q.charlie@example.com" and displayName eq "Charlie"` returns both Users, which it would not if `or` were taken first. The same filter with the `or` in round brackets returns `q.charlie@example.com` alone. The filter `userName sw "q." and not (displayName eq "charlie")` returns the other two Users of the fixture. Each case asserts 200 and the exact matches.

The captured passing exchange is `and-before-or`. The conformance client, with an access token for the seeded SCIM client, created a User with no title. Its filter is the User's `userName`, or another `userName` and `title pr`. With `and` taken before `or` the first alternative alone matches, and the service provider returns the User. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says how the service provider evaluates a filter, and no request a client sends is refused under it.
