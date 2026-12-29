---
id: scimp-073
name: A deleted resource is answered with 404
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
    sections: ["3.6"]
assertion_text: >-
  Service providers MAY choose not to permanently delete the resource but MUST
  return a 404 (Not Found) error code for all operations associated with the
  previously deleted resource.
summary: Once a resource is deleted, every operation on its URI is answered 404, even if the service provider keeps the record internally.
aliases:
  - 404 after DELETE
  - soft delete
  - deleted User
  - GET a deleted resource
---
## What this requires

RFC 7644 Section 3.6: "Service providers MAY choose not to permanently delete the resource but MUST return a 404 (Not Found) error code for all operations associated with the previously deleted resource."

A service provider may keep the record for audit or recovery. To a SCIM client the resource is gone all the same. The rule covers every operation on the resource's URI: GET, PUT, PATCH and a second DELETE. The body is the error response of Section 3.12, with `status` as the string `404`. Table 8 gives the meaning of the code: "Specified resource (e.g., User) or endpoint does not exist."

## Why it exists

Many service providers deactivate an account instead of erasing it. If that choice showed through the protocol, a client could not rely on a DELETE. It would have to know, for each service provider, whether a deleted User comes back as 200 with `active` set to false, as 403 or as 410. One answer for all of them lets a client confirm a deprovisioning with a GET. It also stops a late PUT or PATCH from another client changing or reviving an account that was meant to be closed.

## What non-compliance looks like

A client deletes a User and gets 204. A later GET of the same URI returns 200 with the User and `active` set to false, so a reconciling client concludes that the User still exists and deletes it again on every run. Worse, a PATCH that sets `active` to true is accepted, and the account works again although the client that owned it had deleted it.

## How ProtocolSoup tests it

This service provider does not keep the record. `DeleteUser` in `storage.go` deletes the row, and `DeleteGroup` does the same for a Group. In `handlers.go`, the handlers for GET, PUT, PATCH and DELETE each load the resource by its `id` before they act on it. When the store has none, `storeError` turns the result into a 404 with a SCIM error body.

`TestDeletedResourceIsGone` creates a User and deletes it. It then sends a GET, a PUT, a PATCH and a DELETE to the User's URI, the PUT and PATCH with valid bodies, and asserts for each that the status code is 404 and that the `status` in the error body is the string `404`.

The captured failing exchange is `request-for-a-deleted-user`. The conformance client deletes a User it created, and then sends a GET to the User's URI. The service provider answers 404. The token request and the request that creates the User are not recorded. There is no captured passing exchange: the requirement gives the answer to a request for a resource that was deleted, so every exchange that shows it is a refusal.
