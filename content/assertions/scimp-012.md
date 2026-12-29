---
id: scimp-012
name: A create that conflicts is answered with 409 and uniqueness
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
    sections: ["3.3"]
assertion_text: >-
  If the service provider determines that the creation of the requested
  resource conflicts with existing resources (e.g., a "User" resource with a
  duplicate "userName"), the service provider MUST return HTTP status code 409
  (Conflict) with a "scimType" error code of "uniqueness", as per Section
  3.12.
summary: A create request that conflicts with an existing resource, such as a duplicate userName, is answered with 409 and scimType uniqueness.
aliases:
  - 409 Conflict
  - uniqueness
  - duplicate userName
  - scimType uniqueness
---
## What this requires

RFC 7644 Section 3.3: "If the service provider determines that the creation of the requested resource conflicts with existing resources (e.g., a "User" resource with a duplicate "userName"), the service provider MUST return HTTP status code 409 (Conflict) with a "scimType" error code of "uniqueness", as per Section 3.12."

Both parts are needed: the status code 409, and an error message whose `scimType` is `uniqueness`. Table 9 in Section 3.12 describes that keyword: "One or more of the attribute values are already in use or are reserved." What counts as a duplicate follows from the attribute. RFC 7643 Section 4.1.1 has `userName` unique across all Users of the service provider and case insensitive, so `bjensen` and `BJensen` are the same name.

## Why it exists

A provisioning client often does not know whether an account exists. It may have lost the answer to an earlier POST, or somebody may have created the User by hand. A 409 with `uniqueness` tells it that the request was well formed and that the value is taken, so the next step is to find the existing User and compare. A plain 400 says that the body is wrong, which sends the client looking for a fault that is not there. A 409 alone is ambiguous too, because Table 8 also gives that code for a version number that does not match.

## What non-compliance looks like

A service provider lets the database reject the duplicate and answers 500. The client takes that for a temporary fault and sends the same POST again, with the same result each time. A second service provider compares `userName` exactly and creates `BJensen` beside `bjensen`, so one person has two accounts, and disabling one of them leaves the other active. A third answers 201 and overwrites the User that was there, and the client believes it created a new account.

## How ProtocolSoup tests it

`userNameInUse` in `storage.go` compares the requested `userName` with every stored one, after preparing both with the PRECIS UsernameCaseMapped profile, which ignores case. `CreateUser` returns `ErrConflict` when it finds a match. `storeError` in `handlers.go` turns that into `ErrConflictUniqueness` from `errors.go`, which is a 409 with the `scimType` `uniqueness`, and nothing is stored.

`TestUserNameIsUniqueWithoutRegardToCase` creates a User named `Resource.Test@example.com` and then sends the same body with `resource.test@EXAMPLE.com`. It asserts 409 with a `scimType` of `uniqueness` and a `status` of `409` in the body. The same name with its first part in fullwidth characters, which the profile maps to their ordinary form, is answered 409 `uniqueness` too. The test also sends a `userName` with a space in it, which the profile does not allow and which cannot be compared, and asserts 400 `invalidValue`.

The captured failing exchange is `conflicting-create`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a POST to `/Users` with the `userName` of a User it created beforehand, and the service provider answers 409 with the `scimType` `uniqueness`. The token request, the set-up and the clean-up are not recorded. There is no captured passing exchange: the requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchange is that response.
