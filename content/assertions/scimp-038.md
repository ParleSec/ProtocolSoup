---
id: scimp-038
name: attributes and excludedAttributes are supported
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
    sections: ["3.4.2.5"]
assertion_text: >-
  SCIM clients MAY use one of these two OPTIONAL parameters, which MUST be
  supported by SCIM service providers:
summary: Every SCIM service provider supports the attributes and excludedAttributes parameters, which let a client choose what a returned resource contains.
aliases:
  - attributes parameter
  - excludedAttributes
  - partial resource representation
  - attributes=userName
---
## What this requires

RFC 7644 Section 3.4.2.5: "SCIM clients MAY use one of these two OPTIONAL parameters, which MUST be supported by SCIM service providers:" The two are `attributes` and `excludedAttributes`. They are optional for the client and mandatory for the service provider. That sets them apart from filtering and sorting, which a service provider may leave out.

`attributes` is a list of the names to return, "overriding the set of attributes that would be returned by default". `excludedAttributes` is a list of names "to be removed from the default set of attributes to return". Section 3.9 extends both beyond queries: "Clients MAY request a partial resource representation on any operation that returns a resource within the response by specifying either of the mutually exclusive URL query parameters "attributes" or "excludedAttributes"". A service provider has to act on them for a single resource, for a list, and for the response to a write that returns the resource. What is returned in every case is the minimum set, the attributes whose `returned` characteristic is `always`, such as `id`.

## Why it exists

A User can be large. A Group can carry thousands of `members`, and a client that needs only a `displayName` should not have to fetch them. The parameters also limit how much personal data travels: a client that matches accounts by `userName` need not receive telephone numbers and addresses. A client can depend on this only if support is universal. `ServiceProviderConfig` has no member that announces it, so there would be no way to find out beforehand.

## What non-compliance looks like

A client sends `GET /Groups?excludedAttributes=members` to list the Groups. The service provider treats the parameter as unknown, ignores it, and returns every member of every Group. The response is a valid 200, so the client sees only that the request is slow or that it runs out of memory. Another service provider honours the parameter on a list and ignores it on `GET /Users/{id}`.

## How ProtocolSoup tests it

`newProjection` in `query.go` parses both parameters as attribute paths and refuses a request that uses both, with 400 `invalidValue`. `apply` builds the partial representation from the attribute definitions that `schema.go` resolves.

`TestAttributesToReturn` in `query_test.go` retrieves a User with `attributes=userName` and asserts that the representation has exactly `id`, `schemas` and `userName`. It then selects sub-attributes and an attribute of the enterprise User extension. With `excludedAttributes=emails,id,meta,name.familyName` it asserts that `emails` and `meta` are gone, that `name` holds only `givenName`, and that `id` and `userName` remain. It repeats `attributes` on a list, in the body of a POST to `/Users/.search`, and on a PATCH. A GET with both parameters is answered 400. `TestAttributesApplyToCreateReplaceAndPatch` covers the responses to writes. A POST with `attributes=displayName` is answered 201, a PUT with `attributes=title` and a PATCH with `attributes=nickName` 200, and each representation has exactly `id`, `schemas` and the attribute named. A PUT with `excludedAttributes=title,nickName` returns neither of the two.

The captured passing exchange is `both-parameters-supported`. The conformance client, with an access token for the seeded SCIM client, retrieves a User it created twice. With `attributes=displayName` the representation has `displayName` and no `name`. With `excludedAttributes=displayName` it has `name` and no `displayName`. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider supports, and no request a client sends is refused under it.
