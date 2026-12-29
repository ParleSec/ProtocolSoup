---
id: scimp-114
name: Unicode strings are prepared before they are compared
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
    sections: ["7.8"]
assertion_text: >-
  When comparing Unicode strings such as those in query filters or testing for
  uniqueness of usernames and passwords, strings MUST be appropriately
  prepared before comparison.
summary: A service provider prepares Unicode strings before it compares them, both in query filters and in the uniqueness test for userName.
aliases:
  - case-insensitive filter
  - userName eq filter
  - Unicode comparison in SCIM
  - caseExact
---
## What this requires

RFC 7644 Section 7.8: "When comparing Unicode strings such as those in query filters or testing for uniqueness of usernames and passwords, strings MUST be appropriately prepared before comparison." The section goes on: "See Section 5." That section has a service provider prepare a `userName` or `password` by the PRECIS rules of RFC 7613 before comparing it.

The statement covers two places where strings meet: the uniqueness test on a create or an update, and a comparison in a query filter. What is appropriate depends on the attribute. For a filter, Section 3.4.2.2 adds: "When comparing attributes of type String, the case sensitivity for String type attributes SHALL be determined by the attribute's "caseExact" characteristic (see Section 2.2 of [RFC7643])." So `id`, which is case exact, is compared with regard to case, and `userName`, which is not, is compared without. In either case one character can be encoded in Unicode in more than one way, composed or decomposed, and the two encodings have to be brought to one form first.

## Why it exists

A provisioning client usually looks before it creates. It sends `userName eq` with the name it holds, and creates the User if nothing comes back. That works only if the filter and the uniqueness test agree on which names are the same. If they do not, the client can be told that no such User exists and then be refused as a duplicate. The section sits among the Security Considerations: a name that compares differently in two places can belong to one account in one check and to another in the next.

## What non-compliance looks like

A directory holds `Alice@Example.com` and the service provider stored `alice@example.com`. The client sends a filter with the first form, the service provider compares bytes, and the response has a `totalResults` of 0. The client sends `POST /Users` and gets 409 `uniqueness`. Every later synchronisation repeats the pair of requests, and the account is never linked.

## How ProtocolSoup tests it

`userNameKey` in `storage.go` prepares a `userName` with the PRECIS UsernameCaseMapped profile, and `userNameInUse` compares the prepared forms. For a filter, `compareValue` in `filter.go` passes both strings through `prepared`, which brings every string to Unicode Normalization Form C and applies Unicode case folding first when the attribute is not case exact. A `userName` then also goes through `userNameKey`; a value the profile does not allow, such as part of a name, is compared as `prepared` left it. The sort comparison in `query.go` uses `prepared` too.

`TestUserNameIsUniqueWithoutRegardToCase` asserts 409 `uniqueness` for a second User whose `userName` differs in case only and for one whose first word is in fullwidth characters, and 400 `invalidValue` for a name with a space. `TestFilterOperators` runs a table of filters. In the ones that bear on this rule, `userName eq` finds the User when the name is in upper case and when its first part is in fullwidth characters, while `id eq` with the identifier in upper case finds nothing. `TestStringsArePreparedBeforeComparison` creates a User with a composed `ë` in its `displayName` and its `externalId`. A filter on `displayName` with the decomposed form finds the User, in the same case and in upper case, and so does `sw` with the start of the name. `externalId`, which is case exact, matches the decomposed form and not the same form in upper case. A plain `e` in place of the `ë` finds nothing.

The captured passing exchange is `strings-prepared-before-comparison`. The conformance client, with an access token for the seeded SCIM client, queries for the User it created by its `userName` written in upper case. The service provider prepares both strings before it compares them, and the query returns the User. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
