---
id: scimp-045
name: PUT does not create a resource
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.1"]
assertion_text: >-
  Because SCIM resource identifiers are assigned by the service provider, HTTP
  PUT MUST NOT be used to create new resources.
summary: PUT never creates a SCIM resource, because the service provider assigns the identifier. A PUT to an id that does not exist is answered 404.
aliases:
  - PUT to create a User
  - SCIM upsert
  - client-chosen id
  - 404 on PUT
---
## What this requires

RFC 7644 Section 3.5.1: "Because SCIM resource identifiers are assigned by the service provider, HTTP PUT MUST NOT be used to create new resources."

The rule binds both sides. A client creates a resource with POST to the resource type endpoint and takes the `id` and the location from the response. It uses PUT only on a URI the service provider has issued. A service provider that gets a PUT for an `id` it does not hold creates nothing. Table 8 has the status code for that case, 404: "Specified resource (e.g., User) or endpoint does not exist."

## Why it exists

In plain HTTP a PUT to an unused URI may create the resource there, and the client picks the URI. In SCIM the last segment of that URI is the `id`, and RFC 7644 has the service provider assign it. Creation by PUT would let the client choose the identifier other resources refer to, in `members` or in a manager's `value`. It would also undo deletions. A client that has not heard that a User was removed, and sends its next routine update with PUT, would bring the account back.

## What non-compliance looks like

An administrator deletes a User at the service provider. An hour later the client sends its scheduled PUT to `/Users/2819c223-7f76-453a-919d-413861904646`. The service provider finds no such User, stores the body under that `id` and answers 201. The deleted account exists again, and nobody asked for it. A client can be at fault too: it sends PUT with an identifier from its own directory, reads the 404 as an outage and retries, when it should have sent a POST.

## How ProtocolSoup tests it

`handleReplaceUser` and `handleReplaceGroup` in `handlers.go` look up the stored resource by the `id` in the URI before they store anything. When there is none, `storeError` turns the storage error into a 404 SCIM error and the handler stops. `UpdateUser` and `UpdateGroup` in `storage.go` change existing rows only.

`TestPutDoesNotCreate` sends two PUT requests with complete bodies, one to a User and one to a Group that do not exist. It asserts 404 for each, with a `status` of `404` in the error body. It then sends a GET to each URI and asserts 404 again, so nothing was stored.

There is no captured passing exchange. The requirement says what PUT is not used for, and the exchange that shows it is the PUT the service provider refuses. The captured failing exchange is `put-of-an-unknown-user`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PUT, with a complete User, to the URI of a User that does not exist. The service provider answers 404 and creates nothing. The token request is not recorded.
