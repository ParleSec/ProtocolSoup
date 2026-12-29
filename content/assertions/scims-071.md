---
id: scims-071
name: A value with server uniqueness is unique on the service provider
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  server The value SHOULD be unique within the context of the current SCIM
  endpoint (or tenancy) and MAY be globally unique (e.g., a "username", email
  address, or other server-generated key or counter). No two resources on the
  same server SHOULD possess the same value.
summary: No two resources on a service provider share the value of an attribute whose uniqueness is server, such as userName.
aliases:
  - uniqueness server
  - duplicate userName
  - 409 uniqueness
  - uniqueness
---
## What this requires

RFC 7643 Section 7 defines three keywords for `uniqueness`. The middle one is: "server The value SHOULD be unique within the context of the current SCIM endpoint (or tenancy) and MAY be globally unique (e.g., a "username", email address, or other server-generated key or counter). No two resources on the same server SHOULD possess the same value."

A service provider that publishes `server` for an attribute should refuse a value another of its resources already has. For `userName` the rule is stronger. Section 4.1.1 says: "This identifier MUST be unique across the service provider's entire set of Users." RFC 7644 Section 3.3 gives the response to a creation that conflicts, with a duplicate `userName` as its example: the service provider "MUST return HTTP status code 409 (Conflict) with a "scimType" error code of "uniqueness", as per Section 3.12".

## Why it exists

A client uses such a value as a key. It looks a person up by `userName` and expects one answer, and the service provider usually lets the person sign in with the same value. Two Users with one `userName` make both ambiguous: the client may update or deactivate the wrong one. Publishing the keyword in the schema tells the client in advance which attributes can cause a conflict, so it can handle a 409 as an account that already exists and not as a fault to retry.

## What non-compliance looks like

A client whose first POST timed out sends it again, and the service provider answers 201 both times with two different `id` values. When the person leaves, the client deactivates the one it knows about, and the other stays active. A second form compares by exact case, so `alice@example.com` and `Alice@example.com` both exist although `userName` is case insensitive. A third refuses the duplicate with a bare 500, and the client retries without end.

## How ProtocolSoup tests it

`getUserSchema` in `discovery.go` publishes `userName` with the uniqueness `server`. `userNameInUse` in `storage.go` compares the new name with every stored one through `userNameKey`, which applies the PRECIS comparison that RFC 7644 Section 5 requires and ignores case. `CreateUser` and `UpdateUser` call it while they hold the write lock and return a conflict, which `storeError` in `handlers.go` turns into 409 with the `scimType` `uniqueness`.

`TestUserNameIsUniqueWithoutRegardToCase` creates a User `Resource.Test@example.com`, then sends a second POST with `resource.test@EXAMPLE.com`. It asserts 409 with the `scimType` `uniqueness` and the `status` `409`. A third POST, which spells part of the name in fullwidth characters, is answered 409 `uniqueness` as well, because the PRECIS rules map them to their ordinary form. It also asserts that a `userName` with a space in it, which the PRECIS profile does not allow, is answered 400 `invalidValue`. `TestPublishedCharacteristicsAreTheOnesApplied` reads the User schema from `/Schemas` and asserts that the uniqueness of `userName` is `server`.

The captured passing exchange is `user-name-uniqueness-is-server`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/Schemas/urn:ietf:params:scim:schemas:core:2.0:User`, and the User schema gives `userName` the uniqueness `server`. The token request is not recorded. The captured failing exchange is `second-user-with-the-value`. The client sends a POST to `/Users` with the `userName` of a User it created beforehand, and the service provider answers 409 with the `scimType` `uniqueness`. The token request, the set-up and the clean-up are not recorded.
