---
id: scims-033
name: A User has a non-empty userName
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
  - rfc: RFC 7643
    sections: ["4.1.1"]
assertion_text: >-
  Each User MUST include a non-empty userName value.
summary: Every SCIM User has a userName with at least one character, and a request that would leave a User without one is refused.
aliases:
  - userName required
  - empty userName
  - null userName
  - invalidValue
  - remove userName
---
## What this requires

RFC 7643 Section 4.1.1: "Each User MUST include a non-empty userName value."

An empty string does not satisfy the rule, and neither does `null`, which Section 2.5 treats as no value at all: "Assigning an attribute with the value "null" or an empty array (in the case of multi-valued attributes) has the effect of making the attribute "unassigned"." The rule is about the User, not only about its creation, so it applies to every operation that writes one. A PUT that leaves `userName` out and a PATCH that removes or empties it are refused as well. In RFC 7644 Section 3.12 the `scimType` for a required value that is missing is `invalidValue`. A PATCH that removes a required attribute gets `mutability`, as Section 3.5.2.2 says.

## Why it exists

The `userName` is how a person is known at the service provider. The RFC calls it "A service provider's unique identifier for the user, typically used by the user to directly authenticate to the service provider." A User without one cannot sign in with it and cannot be found by the filter most clients use before they create an account. The empty string is worse than an absent value: it takes part in the uniqueness check, so the first User to have it blocks the second.

## What non-compliance looks like

A client's attribute mapping points at a field that is blank for some employees, and it posts `"userName":""`. The service provider answers 201. The account exists, nobody can use it, and the client records a success. The next blank record is answered 409 `uniqueness`, an error that says nothing about the mapping that caused it.

## How ProtocolSoup tests it

`checkUser` in `handlers.go` refuses a User whose `userName` is empty with 400 `invalidValue`. It runs on the body of a POST or a PUT and on the result of a PATCH, before anything is stored. An absent and a `null` `userName` both read as empty. A PATCH that removes the attribute is refused earlier, by `removeAttribute` in `patch.go`, because the schema marks `userName` as required.

`TestUserNameIsNotEmpty` sends five requests: a POST with an empty `userName`, a POST with `null`, a PUT with an empty value, a PATCH that replaces it with an empty string and a PATCH that removes it. Each is answered 400. The `scimType` is `invalidValue` for the first four and `mutability` for the PATCH that removes the attribute. A final GET asserts that the User the PUT and PATCH requests aimed at still has its original `userName`. `TestSchemasAttributeIsChecked` includes a POST with no `userName` at all and asserts 400 `invalidValue`.

The captured passing exchange is `user-with-a-user-name`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body has a `userName`, and the service provider answers 201 and returns it. The captured failing exchange is `empty-user-name`. The conformance client sends a POST to `/Users` whose `userName` is an empty string. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
