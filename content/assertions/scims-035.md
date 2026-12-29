---
id: scims-035
name: userName is required and case insensitive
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
  - rfc: RFC 7643
    sections: ["4.1.1"]
assertion_text: >-
  This attribute is REQUIRED and is case insensitive.
summary: Every SCIM User must have a userName, and a service provider compares userName values without regard to case.
aliases:
  - userName case insensitive
  - caseExact false
  - PRECIS UsernameCaseMapped
  - userName eq filter
  - uniqueness
---
## What this requires

RFC 7643 Section 4.1.1, on `userName`: "This attribute is REQUIRED and is case insensitive."

There are two rules in the sentence. A User without a `userName` is refused. And wherever the service provider compares the value, `BJensen` and `bjensen` are the same name: in a filter, in sorting and in the uniqueness check. The value does not have to be stored in lower case. RFC 7644 Section 5 says how to compare: "Before comparing or evaluating the uniqueness of a "userName" or "password" attribute, service providers MUST use the preparation, enforcement, and comparison of internationalized strings (PRECIS) preparation and comparison rules described in Sections 3 and 4, respectively, of [RFC7613], which is based on the PRECIS framework specification [RFC7564]." Those rules go further than letter case. They also map fullwidth characters to their ordinary forms, for example.

## Why it exists

Directories and people do not agree on the case of a name. One system exports `BJensen@example.com`, another `bjensen@example.com`, and the person types either. If a service provider treated them as different, a client would search for a User in one spelling, find nothing, and create a second account in the other. Two names that look alike to a reader would then belong to two accounts, which is a way to impersonate somebody.

## What non-compliance looks like

The filter `userName eq "BJENSEN@EXAMPLE.COM"` returns 200 with `totalResults` of 0, although `bjensen@example.com` exists. The client goes on to POST the User, and the service provider, whose unique index is case sensitive too, answers 201. Another service provider compares without regard to case in the uniqueness check and not in the filter. Its client is told that the User does not exist, and then that it is a duplicate.

## How ProtocolSoup tests it

`userNameKey` in `storage.go` prepares a name with the PRECIS UsernameCaseMapped profile. `userNameInUse` compares those keys when a User is created or changed, and `compareValue` in `filter.go` compares them when a filter names `userName`. The User schema in `discovery.go` publishes the attribute as required, with `caseExact` false and a `uniqueness` of `server`. `checkUser` in `handlers.go` refuses a User that has none.

`TestUserNameIsUniqueWithoutRegardToCase` creates a User and posts another whose `userName` differs in case only, and asserts 409 `uniqueness`. A spelling with fullwidth letters gets the same answer. `TestFilterOperators` filters for `userName eq "Q.ALPHA@EXAMPLE.COM"` and gets the one User stored as `q.alpha@example.com`. The same name written partly in fullwidth letters finds the same User.

The captured passing exchange is `user-name-without-regard-to-case`. The conformance client, with an access token for the seeded SCIM client, queries for the User it created by its `userName` written in upper case, and the query returns the User. There are two captured failing exchanges. In `user-without-a-user-name`: the conformance client sends a POST to `/Users` with no `userName`, and the service provider answers 400 with the `scimType` `invalidValue`. In `user-name-in-another-case`: it sends a POST to `/Users` with the `userName` of a User it created beforehand, written in upper case, and the service provider answers 409 with the `scimType` `uniqueness`. The token requests, the creation of the Users worked on and the clean-up are not recorded.
