---
id: scimp-118
name: Access control tells client applications apart by their need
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["7.7"]
assertion_text: >-
  Service providers SHOULD define an access control model that differentiates
  between individual client applications and their specific need to access
  information, and any User self-service rights to review and update personal
  profile information.
summary: A service provider gives each client application the access it needs, so a client allowed to read Users is not thereby allowed to change them.
aliases:
  - scim.read and scim.write
  - insufficient_scope
  - SCIM access control
  - least privilege provisioning client
  - User self-service
---
## What this requires

RFC 7644 Section 7.7: "Service providers SHOULD define an access control model that differentiates between individual client applications and their specific need to access information, and any User self-service rights to review and update personal profile information."

The service provider has to know which client is calling and to decide what that client may do. Section 2 makes the first half a MUST: "Regardless of methodology, the SCIM service provider MUST be able to map the authenticated client to an access control policy in order to determine the client's authorization to retrieve and update SCIM resources." The model itself is left open. Where a User may read or change their own profile, that is a separate right from anything a client application holds.

In ProtocolSoup a client gets the scopes its registration at the authorization server allows: `scim.read` to retrieve and `scim.write` to change. The service provider has no self-service alias, so a User has no access of its own.

## Why it exists

SCIM clients do different jobs. A provisioning client creates and deletes accounts, while a reporting tool or an address book only reads them. If every authenticated client gets everything, the least protected one sets the security of the whole directory: a token taken from the reporting tool can delete every User. With access set by need, the same token gives its thief only what the tool could do.

## What non-compliance looks like

The service provider checks that a token is valid and looks no further. A client that was set up to read sends `DELETE /Users/{id}` and gets 204. The fault stays hidden while the client behaves, and shows itself when its token leaks or a mistake in its code issues a write. Another sign is a single token shared by every integration, which leaves no way to tell the clients apart in a policy or in an audit record.

## How ProtocolSoup tests it

`authenticate` in `auth.go` reads the client from the `client_id` claim of the access token and its scopes from the `scope` claim. `requiredScope` asks for `scim.read` for a GET, a HEAD and a POST to `/.search`, and for `scim.write` for everything else. `authorize` answers a request whose token lacks the scope with 403 and a `Bearer` challenge that carries `insufficient_scope` and names the scope needed. `scim.write` does not include `scim.read`.

`TestScopeDecidesRetrievalAndUpdate` sends seven requests. A `scim.read` token gets 200 for `GET /Users` and for a POST query, and 403 for a create and a delete. A `scim.write` token gets 201 for a create and 403 for `GET /Users`. A token with both gets 200 for `GET /Groups`. For each 403 the test asserts the `insufficient_scope` error, the scope named in the challenge and a `status` of `403` in the body.

The captured passing exchange is `retrieval-with-read-access`. The conformance client's access token for the seeded SCIM client is limited to `scim.read` and does not grant `scim.write`. It retrieves a User with GET, and the service provider answers 200. The captured failing exchange is `client-not-given-write-access`. With an access token limited in the same way, the client sends a PATCH that would change a User, and the service provider answers 403. In both, the token requests, and the requests that create and delete the User with a second token, are not recorded.
