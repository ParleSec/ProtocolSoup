---
id: scims-018
name: The service provider assigns id and meta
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
  - rfc: RFC 7643
    sections: ["3.1"]
assertion_text: >-
  When accepted by a service provider (e.g., after a SCIM create), the
  attributes "id" and "meta" (and its associated sub-attributes) MUST be
  assigned values by the service provider.
summary: The service provider assigns id and meta when it accepts a resource, and ignores values a client sends for them.
aliases:
  - id assigned by service provider
  - meta.created
  - meta.location
  - client-supplied id
  - readOnly attributes
---
## What this requires

RFC 7643 Section 3.1: "When accepted by a service provider (e.g., after a SCIM create), the attributes "id" and "meta" (and its associated sub-attributes) MUST be assigned values by the service provider."

The definitions in the same section say what this means for the client. The value of `id` "is always issued by the service provider and MUST NOT be specified by the client". On `meta`: "This attribute SHALL be ignored when provided by clients." Its sub-attributes are `resourceType`, `created`, `lastModified`, `location` and `version`, and support for `version` is optional.

A client that sends either attribute on a create does not cause an error. RFC 7644 Section 3.3: "In the request body, attributes whose mutability is "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be ignored." The service provider creates the resource with its own values and returns them.

## Why it exists

The `id` is the key every later request uses, and it has to be unique across all resources the service provider holds. Only the service provider can see them all. Two clients that chose their own ids could collide, or one could pick an id that belongs to a resource it cannot see. A client has `externalId` for its own identifier. The values in `meta` are statements by the service provider about when it stored the resource and where it serves it, and a value taken from a client would be a claim about a system the client does not run.

## What non-compliance looks like

A client creates a User with an `id` of its own and a `meta.created` from 1999. A service provider that copies the body stores both. A second client that relies on `meta.created` reads a date on which the resource did not exist there, and a `meta.location` supplied by the first client sends it to another host. In a milder form, the service provider returns no `meta` at all, and the client has no `version` to send in `If-Match`.

## How ProtocolSoup tests it

`CreateUser` in `storage.go` replaces whatever `id` the body had with a new UUID, and `meta` with its own `resourceType`, `created`, `lastModified` and `version`. `describeUser` in `handlers.go` adds `location`. `CreateGroup` and `describeGroup` do the same for a Group.

`TestCreatedUserIsDescribedByItsHeaders` creates a User without either attribute. It asserts 201, a non-empty `id`, a `meta.location` made of the base URI and that `id`, a `version` equal to the `ETag` header, a `created` equal to `lastModified`, and a `resourceType` of `User`. `TestClientCannotSetReadOnlyAttributes` sends an `id`, a `meta` with a `resourceType` of `Group`, a date in 1999, another host and a made-up version, and a `groups` value. It asserts 201, another `id`, the service provider's `resourceType`, `version` and base URI in `meta`, and no `groups`. It also asserts that `created` is not the date in 1999 and that `lastModified` equals it.

The captured passing exchange is `id-and-meta-assigned`. The conformance client creates a User with POST. The body has no `id` and no `meta`. The User the service provider returns has an `id`, and a `meta` with `resourceType`, `created`, `lastModified`, `location` and `version`. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
