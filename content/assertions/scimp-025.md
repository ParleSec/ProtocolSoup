---
id: scimp-025
name: Expressions in square brackets apply to one value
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
  Service providers MAY support complex filters where expressions MUST be
  applied to the same value of a parent attribute specified immediately before
  the left square bracket ("[").
summary: Conditions written inside square brackets all have to hold for one and the same value of the multi-valued attribute before them.
aliases:
  - emails[type eq "work"]
  - valuePath
  - complex attribute filter grouping
  - square brackets in a SCIM filter
---
## What this requires

Table 5 of RFC 7644 Section 3.4.2.2 lists the grouping operators. The Behavior cell of `[ ]`, complex attribute filter grouping, begins: "Service providers MAY support complex filters where expressions MUST be applied to the same value of a parent attribute specified immediately before the left square bracket ("[")."

Support is optional. The meaning is not. A service provider that accepts `emails[type eq "work" and value co "@example.com"]`, a filter of the kind Figure 2 of the RFC gives as an example, takes each value of `emails` in turn and evaluates the whole bracketed expression against that value. The resource matches when one value satisfies all of it. A `type` taken from one email and a `value` taken from another do not add up to a match.

## Why it exists

Without brackets, each expression on a multi-valued attribute stands alone. The section says so: "If the specified attribute in a filter expression is a multi-valued attribute, the filter matches if any of the values of the specified attribute match the specified criterion". So `emails.type eq "work" and emails.value co "@home.example"` matches a User who has any work email and any address at that domain, even when the two are different values. Brackets are how a client asks the narrower question. They serve that purpose only if every service provider binds the conditions to one value.

## What non-compliance looks like

A service provider parses the brackets and then rewrites them as two independent conditions joined by `and`. A client looks for the User whose work email is `sam@example.com`, with `emails[type eq "work" and value eq "sam@example.com"]`. The response also holds a User who lists that address as a home email and has some other work email. The client links its account to the wrong resource.

## How ProtocolSoup tests it

`parseAttrExpr` in `filter.go` parses the brackets into a `valuePathExpr`. `evalFilter` takes the values of the parent attribute one at a time and calls `matchValue`, which evaluates the inner expression with only that value in view. The first value that satisfies all of it makes the resource match. If none does, the result is false.

`TestFilterOperators` in `query_test.go` has two cases for this. Its fixture includes a User with a work email, `alpha@work.example.com`, and a home email, `alpha@home.example.com`. The filter `emails[type eq "work" and value co "alpha@"]` returns that User alone. The filter `emails[type eq "home" and value co "alpha@work"]`, whose conditions hold only across the two values, returns nothing. Both are answered 200, and the test checks `totalResults` against the expected number of matches, 1 and 0.

The captured passing exchange is `conditions-on-one-value`. The conformance client, with an access token for the seeded SCIM client, created a User with a work email and a home email. It queries for an email that has the type work and the home address, and the query returns nothing: no one value has both. It then queries for the type work and the work address, and the query returns the User. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider does with a filter, and no request a client sends is refused under it.
