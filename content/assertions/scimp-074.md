---
id: scimp-074
name: A deleted resource is left out of query results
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
  Service providers MUST omit the resource from future query results.
summary: A service provider leaves a deleted resource out of the results of every later query.
aliases:
  - deleted User in query results
  - totalResults 0
  - soft delete and filters
  - query after DELETE
---
## What this requires

RFC 7644 Section 3.6: "Service providers MUST omit the resource from future query results."

The resource is the one the sentence before it describes, a resource a client has deleted. That sentence lets the service provider keep the record: "Service providers MAY choose not to permanently delete the resource but MUST return a 404 (Not Found) error code for all operations associated with the previously deleted resource." A service provider that does so has to exclude the record from every query as well, at `/Users`, at the Base URI, and in the `totalResults` count. A filter that names the deleted User exactly, by `userName` or `id`, finds nothing.

## Why it exists

The 404 rule covers a client that knows the URI. Most reconciling clients do not start there: they list the Users or filter on `userName`, and act on what comes back. A deleted User in that list looks like a live one. Without this rule the two views of the service provider would disagree, with a resource that can be found by a query and not be retrieved by its `meta.location`.

## What non-compliance looks like

A client deletes a User and later queries `/Users?filter=userName eq "…"` to see whether the account exists. The service provider answers with `totalResults` 1 and the deleted User. The client skips the creation of a returning employee's account because it believes that there is one, then gets 404 when it tries to update it. In a milder form the resource is left out of `Resources` but still counted in `totalResults`, and a client that pages through the list waits for a resource that never arrives.

## How ProtocolSoup tests it

`DeleteUser` in `storage.go` deletes the User's row, and `DeleteGroup` deletes a Group's. A query loads its candidates with `ListAllUsers` and `ListAllGroups`, which read the same tables, so a deleted resource is not among them. `run` in `query.go` applies the filter to those candidates and takes `totalResults` from what matched.

`TestDeletedResourceIsGone` creates a User, deletes it, and sends two queries with the filter `userName eq "deleted.user@example.com"`, one to `/Users` and one to the Base URI, which covers Users and Groups. It asserts for each that no resource is listed and that `totalResults` is 0.

The captured passing exchange is `deleted-user-not-in-results`. The conformance client deletes a User it created, and then queries for the User's `userName`. The service provider answers 200 with `totalResults` 0. The token request and the request that creates the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
