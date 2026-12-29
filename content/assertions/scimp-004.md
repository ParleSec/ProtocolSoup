---
id: scimp-004
name: The scopes of an access token decide what it allows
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
    sections: ["2.1"]
assertion_text: >-
  When using bearer tokens or PoP tokens that represent an authorization
  grant, such as a grant issued by OAuth (see [RFC6749]), implementers SHOULD
  consider the type of authorization granted, any authorized scopes (see
  Section 3.3 of [RFC6749]), and the security subject(s) that SHOULD be mapped
  from the authorization when considering local access control rules.
summary: The scopes an OAuth access token carries decide which SCIM requests it allows, so a token to write does not also let a client read.
aliases:
  - scim.read
  - scim.write
  - OAuth scopes for SCIM
  - insufficient_scope
  - bearer token scope
---
## What this requires

RFC 7644 Section 2.1: "When using bearer tokens or PoP tokens that represent an authorization grant, such as a grant issued by OAuth (see [RFC6749]), implementers SHOULD consider the type of authorization granted, any authorized scopes (see Section 3.3 of [RFC6749]), and the security subject(s) that SHOULD be mapped from the authorization when considering local access control rules."

The sentence names three inputs to the access decision: the type of grant behind the token, the scopes in it and the subject it stands for. The section lists common cases of the last, including "A client using an assertion to authenticate and/or act on behalf of itself" and "A client acting on behalf of a user". RFC 7644 defines no scope values, so each service provider chooses its own and documents them. This one defines two. `scim.read` allows retrieval, and `scim.write` allows creation, modification and deletion.

## Why it exists

A valid access token proves that an authorization server issued it. How much it allows is written in the token, and only the service provider can apply that to SCIM operations. If the service provider ignores the scopes, the authorization server's decision to grant less has no effect: a client that asked for the narrowest token holds the widest one. Scopes also have to be read exactly.

## What non-compliance looks like

A client's token grants `scim.write` alone. It sends `GET /Users` and is answered 200 with every User, although nobody granted it retrieval. In the reverse form a token with `scim.read` replaces a User with PUT and is answered 200. A third service provider refuses correctly and says nothing useful: the 403 names no scope, so the client cannot tell which one to request and asks for all of them.

## How ProtocolSoup tests it

`authenticate` in `auth.go` reads the `scope` claim of the validated access token as a space-separated list and the `client_id` claim as the client the token was issued to. `requiredScope` maps the request to one scope: `scim.read` for GET, HEAD and a POST to a path that ends in `/.search`, and `scim.write` for every other request. Neither scope includes the other. When the scope is missing, `refuse` answers 403 and writes `error="insufficient_scope"` and the scope needed into `WWW-Authenticate`.

`TestScopeDecidesRetrievalAndUpdate` checks both directions. The token with `scim.write` creates a User with 201 and is answered 403 for `GET /Users`, with `scim.read` named in the header. The token with `scim.read` is answered 200 for a GET and for a POST query, and 403 for a POST to `/Users` and for a DELETE, with `scim.write` named. A token with both scopes is answered 200 for `GET /Groups`.

The captured passing exchange is `write-scope-replaces`. The conformance client acts as a provisioning client whose access token for the seeded SCIM client grants `scim.write` and not `scim.read`. It replaces a User with PUT, which needs `scim.write`, and the service provider answers 200. The captured failing exchange is `write-scope-does-not-retrieve`. With a token of the same scope the client sends a GET for a User, which needs `scim.read`. The service provider answers 403, and the `WWW-Authenticate` header names `scim.read`. In both, the token requests, and the requests that create and delete the User with a second token, are not recorded.
