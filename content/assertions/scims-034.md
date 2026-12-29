---
id: scims-034
name: userName is unique among the service provider's Users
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
  This identifier MUST be unique across the service provider's entire set of
  Users.
summary: No two Users of a SCIM service provider have the same userName, and a request that would create a duplicate is answered 409 uniqueness.
aliases:
  - duplicate userName
  - 409 Conflict
  - uniqueness
  - userName already in use
---
## What this requires

RFC 7643 Section 4.1.1, on `userName`: "This identifier MUST be unique across the service provider's entire set of Users."

The service provider enforces this on every write, so a PUT or PATCH that would give a User somebody else's `userName` is refused as well as a POST. RFC 7644 Section 3.3 names the answer for a creation: "If the service provider determines that the creation of the requested resource conflicts with existing resources (e.g., a "User" resource with a duplicate "userName"), the service provider MUST return HTTP status code 409 (Conflict) with a "scimType" error code of "uniqueness", as per Section 3.12." What counts as the same value depends on how names are compared. The next sentence of Section 4.1.1 makes `userName` case insensitive, so `bjensen` and `BJensen` are one name.

## Why it exists

People authenticate with the `userName`, so two Users that share one leave the service provider unable to say who is signing in. Provisioning clients rely on it too. Before it creates an account, a client typically filters on `userName` to see whether the person is already there, and expects one answer or none. The 409 also makes a retry safe: a client that lost the response to its first POST learns that the User exists, instead of creating a second one.

## What non-compliance looks like

Two POST requests with the same `userName` are both answered 201. The client deactivates one of the two Users when the person leaves, and the other stays active with the same name. A service provider that detects the duplicate and answers 500, or 400 without a `scimType`, is little better: the client reads a server fault or a malformed request, and does not look for the existing User.

## How ProtocolSoup tests it

`userNameInUse` in `storage.go` compares the new name with that of every other stored User. `CreateUser` and `UpdateUser` call it while they hold the write lock, so two simultaneous requests cannot both pass. `storeError` in `handlers.go` turns a conflict into 409 with the `scimType` `uniqueness`.

`TestUserNameIsUniqueWithoutRegardToCase` creates a User and posts a second whose `userName` differs in case only. It asserts 409, the `scimType` `uniqueness` and a `status` of `409` in the body. A `userName` that differs only in having fullwidth letters is refused with 409 `uniqueness` too. The test also posts a `userName` with a space in it, which the comparison rules do not allow, and asserts 400 `invalidValue`. `TestPatchKeepsUserNameUnique` sends a PATCH that replaces one User's `userName` with another User's, partly in upper case, and asserts 409 `uniqueness`.

The captured passing exchange is `two-user-names`. The conformance client, with an access token for the seeded SCIM client, creates two Users with POST whose `userName` values differ. The service provider answers 201 to both. The captured failing exchange is `user-name-in-use`. The conformance client sends a POST to `/Users` with the `userName` of a User it created beforehand. The service provider answers 409 with the `scimType` `uniqueness`. The token requests, the creation of that first User and the clean-up are not recorded.
