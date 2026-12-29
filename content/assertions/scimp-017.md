---
id: scimp-017
name: A query response with results carries Resources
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2"]
assertion_text: >-
  Resources A multi-valued list of complex objects containing the requested
  resources. This MAY be a subset of the full set of resources if pagination
  (Section 3.4.2.4) is requested. REQUIRED if "totalResults" is non-zero.
summary: A SCIM query response whose totalResults is not zero carries Resources, the list of matching resources or one page of it.
aliases:
  - Resources attribute
  - SCIM query results
  - subset of resources
  - empty Resources array
---
## What this requires

RFC 7644 Section 3.4.2 defines `Resources` for a query response: "A multi-valued list of complex objects containing the requested resources. This MAY be a subset of the full set of resources if pagination (Section 3.4.2.4) is requested. REQUIRED if "totalResults" is non-zero."

The attribute is an array, also when it holds one resource, and its name starts with a capital letter. The condition is on `totalResults` and not on what the page holds. If the query matched something, `Resources` is present, even when the page is empty because the client sent `count=0` or a `startIndex` past the end. When nothing matched, the service provider may leave it out or send an empty array.

## Why it exists

`totalResults` and `Resources` have to tell the same story. A client that reads a total of 3 and finds no `Resources` cannot tell a page with nothing on it from a response that was cut short or from a service provider that failed halfway. Tying the attribute to a total other than zero removes the doubt: the array is there, and its length says how many resources this response holds. The clause on subsets tells the client to expect a part. It has to use `totalResults` to find out whether it has all of them.

## What non-compliance looks like

A service provider answers a filter that matches one User with `"totalResults":1` and puts the User's attributes directly in the message, or in an attribute named `resources`. A client that reads `Resources` finds nothing. It decides that the User does not exist, sends a POST, and is answered 409 `uniqueness`. Another service provider sends a single object in `Resources` where the array should be, and a client that iterates over the value fails on it.

## How ProtocolSoup tests it

`run` in `query.go` starts each response with an empty `Resources` array and appends the resources of the page. The `ListResponse` type in `resources.go` writes the attribute in every case, so a query with no matches gets an empty array.

`TestPagination` sends seven paged queries whose filter matches three Users. It compares the `userName` values in `Resources`, in order, with the page it expects: one User for four of the queries and none for three. It asserts `totalResults` of 3 and that `Resources` is present in each response, the three empty pages included. `TestFilterOperators` runs 37 filters against `/Users` and asserts, for each, that `Resources` holds exactly the Users expected and that `totalResults` is their number.

The captured passing exchange is `resources-of-the-response`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the User it created. `totalResults` is 1, and the response carries `Resources` with that User. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
