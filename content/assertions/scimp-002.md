---
id: scimp-002
name: The authenticated client is mapped to an access control policy
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
  - bearer
problem_domains:
  - provisioning
  - authorization
related_concepts:
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["2"]
assertion_text: >-
  Regardless of methodology, the SCIM service provider MUST be able to map the
  authenticated client to an access control policy in order to determine the
  client's authorization to retrieve and update SCIM resources.
summary: A SCIM service provider maps each authenticated client to an access control policy that decides what the client may retrieve and update.
aliases:
  - scim.read
  - scim.write
  - access control policy
  - insufficient_scope
  - SCIM authorization
---
## What this requires

RFC 7644 Section 2: "Regardless of methodology, the SCIM service provider MUST be able to map the authenticated client to an access control policy in order to determine the client's authorization to retrieve and update SCIM resources."

Authentication answers who the client is, and this rule asks for the step after it. Whatever the method, the service provider has to be able to go from the authenticated client to a statement of what it may do. The RFC does not say what the policy looks like: "The authorization model and the process by which this is done are beyond the scope of this specification." For bearer tokens it says that the service provider "must have a method for validating, parsing, and/or "introspecting" the bearer token for the relevant authentication and authorization information".

## Why it exists

A SCIM endpoint can list every User, change any of them and delete them all. Clients need very different parts of that. A reporting tool reads, and a provisioning client also creates and deactivates. If a valid credential were the whole test, the tool that only reads would hold the power to delete the directory, and its loss would be as serious as the loss of the most powerful client. The words "Regardless of methodology" close the gap for schemes such as TLS client authentication, which identify a client and carry no permissions.

## What non-compliance looks like

A service provider checks that a token is valid and stops there. A client whose token was issued for reading sends `POST /Users` and is answered 201, or sends a DELETE and is answered 204. Another accepts a token issued for a different resource because the signature checks out, and so serves a client that was never granted access to SCIM.

## How ProtocolSoup tests it

`authenticate` in `auth.go` validates the access token and returns the `client_id` it was issued to with the scopes it grants. `requiredScope` gives the policy: `scim.read` for GET, HEAD and a POST to a path that ends in `/.search`, and `scim.write` for everything else. `authorize` compares the two. A token without the needed scope is answered 403 with `insufficient_scope` and the scope named in `WWW-Authenticate`.

`TestScopeDecidesRetrievalAndUpdate` sends seven requests. A token with `scim.read` retrieves and queries with 200, and is answered 403 for a POST to `/Users` and for a DELETE. A token with `scim.write` creates a User with 201 and is answered 403 for a GET. A token with both scopes retrieves with 200. Each 403 names the missing scope. `TestAccessTokenThatFailsValidationIsRefused` sends eight tokens that fail validation and asserts 401 `invalid_token` for each: a string that is not a JWT, a token signed by another key, an expired one, an ID Token, one from another issuer, one for another resource, a revoked one, and one bound to a key.

The captured passing exchange is `client-allowed-to-create`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, creates a User with POST. Its token grants `scim.read` and `scim.write`, the scopes the seeded client is registered for, and the service provider answers 201. The captured failing exchange is `create-without-the-write-scope`. The client's access token grants `scim.read` and not `scim.write`. It sends a POST to `/Users`, and the service provider answers 403 with a `WWW-Authenticate` header that names the scope the request needs. The token requests and the clean-up are not recorded.
