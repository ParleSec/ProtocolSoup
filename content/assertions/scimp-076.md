---
id: scimp-076
name: A successful DELETE is answered with 204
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.6"]
assertion_text: >-
  In response to a successful DELETE, the server SHALL return a successful
  HTTP status code 204 (No Content).
summary: A service provider answers a successful DELETE with 204 (No Content) and no body.
aliases:
  - 204 No Content
  - SCIM DELETE status code
  - delete a User
  - DELETE response body
---
## What this requires

RFC 7644 Section 3.6: "In response to a successful DELETE, the server SHALL return a successful HTTP status code 204 (No Content)."

One status code is allowed for success. It is not 200 with the deleted resource, and not 202 for a deletion that is still to be done. As the name of the code says, the response has no content, so there is no SCIM message to parse. A DELETE that does not succeed gets an error from Section 3.12 instead: 404 for a resource that does not exist, or 412 when an `If-Match` header names an old version.

## Why it exists

HTTP by itself leaves a server several ways to report that a DELETE worked, and a client that supports only some of them would misread the rest. A fixed code tells the client three things without a body: the resource is gone, the deletion is complete, and there is nothing further to read. Those are what a deprovisioning client has to record. After a 204 it can expect the 404 that Section 3.6 requires for any later operation on the URI.

## What non-compliance looks like

A service provider answers 200 with an empty body. A client that parses the body of every 200 as JSON raises an exception, marks the deprovisioning as failed and sends the DELETE again, which is now answered 404. Another answers 202 and queues the work. The client counts the User as deleted while the account can still sign in, and nothing in the protocol tells it when that ends.

## How ProtocolSoup tests it

`handleDeleteUser` in `handlers.go` loads the User, checks any `If-Match` header against its version, deletes it from the store and then writes the status 204 and nothing else. `handleDeleteGroup` does the same for a Group. The deletion is done before the response is sent. A User or Group that does not exist is answered 404.

`TestDeletedResourceIsGone` creates a User and sends a DELETE to its URI. It asserts that the status code is 204 and that the body has a length of zero. The rest of the test shows that the deletion took effect: later operations on the URI are answered 404, queries do not list the User, and its `userName` can be used again.

The captured passing exchange is `deleted-with-204`. The conformance client sends a DELETE for a User it created, and the service provider answers 204 (No Content) with no body. The token request and the request that creates the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
