---
id: scims-019
name: Every representation of a resource includes its id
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
  id A unique identifier for a SCIM resource as defined by the service
  provider. Each representation of the resource MUST include a non-empty "id"
  value.
summary: Every representation of a SCIM resource carries a non-empty id, even when the client asks for selected attributes only.
aliases:
  - id always returned
  - attributes query parameter
  - excludedAttributes=id
  - returned always
  - partial representation
---
## What this requires

RFC 7643 Section 3.1 defines `id`: "A unique identifier for a SCIM resource as defined by the service provider. Each representation of the resource MUST include a non-empty "id" value."

A representation is any form in which the resource is returned: the response to a POST, GET, PUT or PATCH, and each entry in a list. The section gives `id` "a "returned" characteristic of "always"", and RFC 7644 Section 3.9 builds on it. A client may ask for a partial representation with `attributes` or `excludedAttributes`, and in both cases each resource contains the minimum set. "The minimum set is composed of those attributes that have their "returned" characteristic set to "always" (see Section 2.2 of [RFC7643])." So `attributes=userName` returns the `id` as well, and `excludedAttributes=id` does not remove it.

## Why it exists

The `id` is what a client needs to act on what it received. A PUT, a PATCH and a DELETE all go to a URI that contains it, and membership of a Group is expressed with it. A client that lists Users and asks for `userName` only, to keep the response small, still has to know which resource each entry is. A `userName` can change, while the `id` is "a stable, non-reassignable identifier that does not change when the same resource is returned in subsequent requests".

## What non-compliance looks like

A client sends `GET /Users?attributes=userName` to match its accounts with those of the service provider. A service provider that applies the parameter literally returns entries with a `userName` and no `id`. The client can match a name but has nothing to address the resource with, so it sends one more query per User. A client that does not check for the absence builds the URI `/Users/` with an empty last segment and sends its update to the collection.

## How ProtocolSoup tests it

`writeResource` in `handlers.go` writes the whole resource, or the part a client selected with `projection.apply` in `query.go`. For `attributes`, that function starts from the common attributes whose `returned` is `always`, which are `id` and `schemas`, and adds the ones named. For `excludedAttributes`, it removes the ones named from the whole resource, except those that are always returned. The entries of a list are cut down by the same function.

`TestResourceIdentifiers` lists the Users and Groups at the base URI and asserts that every entry has a non-empty `id` that no other entry has and that does not contain the reserved word `bulkId`. It then asserts that one User keeps its `id` in the responses to a PUT, a PATCH and a GET with `attributes=title`. `TestAttributesToReturn` asserts that a GET with `attributes=userName` returns exactly `id`, `schemas` and `userName`. A list, a POST to `/.search` and a PATCH with one selected attribute likewise return that attribute with `id` and `schemas`, and `excludedAttributes` that names `id` leaves it in place.

The captured passing exchange is `id-in-a-partial-representation`. The conformance client retrieves a User it created and asks for the `userName` only, with the `attributes` query parameter. The representation the service provider returns still carries the `id`. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange, because the requirement describes what the service provider returns, and no client request is refused under it.
