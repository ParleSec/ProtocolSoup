---
id: scims-026
name: meta sent by a client is ignored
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
  - rfc: RFC 7643
    sections: ["3.1"]
assertion_text: >-
  meta A complex attribute containing resource metadata. All "meta"
  sub-attributes are assigned by the service provider (have a "mutability" of
  "readOnly"), and all of these sub-attributes have a "returned"
  characteristic of "default". This attribute SHALL be ignored when provided
  by clients.
summary: The service provider assigns every meta sub-attribute itself and ignores a meta attribute that a client sends with a resource.
aliases:
  - meta readOnly
  - client-supplied meta
  - meta.created
  - meta.resourceType
  - mutability
---
## What this requires

RFC 7643 Section 3.1 defines the common attribute `meta`: "meta A complex attribute containing resource metadata. All "meta" sub-attributes are assigned by the service provider (have a "mutability" of "readOnly"), and all of these sub-attributes have a "returned" characteristic of "default". This attribute SHALL be ignored when provided by clients."

When a POST or PUT body carries `meta`, the service provider performs the request as if it were absent and answers with its own `resourceType`, `created`, `lastModified`, `location` and `version`. It does not refuse the request. A client can therefore read a resource, change it, and send the whole representation back without removing anything. RFC 7644 Section 3.1 says so for PUT: "There is no need for a SCIM client to discover which attributes are "readOnly", and the client does not need to remove them from a PUT request in order to be accepted."

PATCH works differently, because each operation names its target. RFC 7644 Section 3.5.2: "For example, a client MUST NOT modify an attribute that has mutability "readOnly" or "immutable"." An operation aimed at `meta` gets an error.

## Why it exists

`meta` is the service provider's own statement about a resource: when it was added, when it last changed, where it is and which version it is. Clients use it to find recent changes and to make conditional requests. If a client could write it, one client could backdate a User or set a version that makes another client's precondition pass. Ignoring the value, instead of refusing it, keeps the ordinary read, modify and replace sequence working.

## What non-compliance looks like

A service provider stores the body as sent. A POST with `meta.created` of 1999 returns a User that appears to be decades old, and a `meta.resourceType` of `Group` on a User sends the client's parser to the wrong schema. The opposite fault is a service provider that answers 400 to a PUT because the body includes the `meta` it returned a moment earlier.

## How ProtocolSoup tests it

`handleCreateUser` and `handleReplaceUser` in `handlers.go` hand the User to `CreateUser` and `UpdateUser` in `storage.go`, which build a new `meta` and drop the one in the body. `describeUser` in `handlers.go` then adds `meta.location`.

`TestClientCannotSetReadOnlyAttributes` posts a User whose `meta` has the `resourceType` `Group`, a `created` time in 1999, a `location` on another host and a version. It asserts 201, and that the response has the `resourceType` `User`, version `W/"1"`, a `location` under this service provider's own base, and a `created` time that is not the one sent and equals `lastModified`. `TestPatchRespectsMutability` covers the PATCH side. An operation that replaces `meta.created` is answered 400 with the `scimType` `mutability`, as are eight other operations, on `id`, `groups` and other protected targets.

The captured passing exchange is `client-meta-is-ignored`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body carries a `meta` with a `resourceType`, a `created` time and a version the client chose. The service provider answers 201, and the `meta` of the User it returns holds its own values. The token request and the clean-up are not recorded. There is no captured failing exchange: the service provider ignores a `meta` in the body of a POST or a PUT and refuses no request for it. A PATCH operation that names `meta` is refused under another requirement, in RFC 7644 Section 3.5.2.
