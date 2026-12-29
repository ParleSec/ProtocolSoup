---
id: scimp-003
name: The subject and the resource decide whether a request is allowed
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
    sections: ["2"]
assertion_text: >-
  When processing requests, the service provider SHOULD consider the subject
  performing the request and whether or not the action is appropriate given
  the subject and the resource affected by the request.
summary: A SCIM service provider weighs who sends a request, what the request does and which resource it affects before it acts.
aliases:
  - subject authorization
  - 403 Forbidden
  - SCIM DELETE scope
  - scim.write
  - least privilege
---
## What this requires

RFC 7644 Section 2: "When processing requests, the service provider SHOULD consider the subject performing the request and whether or not the action is appropriate given the subject and the resource affected by the request."

Three things go into the decision: the subject, the action and the resource. The next sentence says where the first comes from: "The subject performing the request is usually determined directly or indirectly from the "Authorization" header present in the request." The RFC gives an example of a policy that depends on the resource: "a subject MAY be permitted to retrieve and update their own "User" resource but will normally have restricted ability to access resources associated with other Users".

At this service provider the subject of an access token is the client the authorization server issued it to. The scopes the token carries decide what that subject may do to a resource. Its clients are provisioning clients that act on all Users and Groups, so the policy does not single out one User as the subject's own.

## Why it exists

A SCIM URL says what is to be changed and nothing about whether the sender should change it. `DELETE /Users/{id}` is an ordinary request from the client that manages leavers and a serious fault from a client that exports a phone list. The two requests are identical apart from the `Authorization` header. A service provider that checks only that the credential is valid treats them the same way.

## What non-compliance looks like

A client holds a token granted for reading. It sends `DELETE /Users/{id}`, by a fault or because the token was stolen, and the service provider answers 204. The User is gone, and the client never had authority to remove it.

## How ProtocolSoup tests it

`authorize` in `auth.go` runs before any handler. It takes the client and its scopes from the validated access token, asks `requiredScope` what the method and path need, and answers 403 with `insufficient_scope` if the token does not grant it. The rule is the same for every User and Group. In a Looking Glass session, an event records the decision and the scope the request needs.

`TestScopeDecidesRetrievalAndUpdate` sends seven requests with three tokens. The token with `scim.read` is answered 200 for `GET /Users` and for a POST to `/.search`, and 403 for a POST to `/Users` and a DELETE of a User. The token with `scim.write` is answered 201 for a POST to `/Users` and 403 for a GET. The token with both is answered 200 for `GET /Groups`. Each 403 has `insufficient_scope` and the missing scope in `WWW-Authenticate`, and `status` `403` in the body.

The captured passing exchange is `retrieval-with-the-read-scope`. The conformance client acts as a provisioning client whose access token for the seeded SCIM client grants `scim.read` and not `scim.write`. It retrieves a User with GET, an action its token allows on the resource, and the service provider answers 200. The captured failing exchange is `deletion-with-the-read-scope`. With a token of the same scope the client sends a DELETE for a User, an action its token does not allow on the resource, and the service provider answers 403. In both, the token requests, and the requests that create and delete the User with a second token, are not recorded.
