---
id: scimp-039
name: excludedAttributes does not remove an always-returned attribute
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
    sections: ["3.4.2.5"]
assertion_text: >-
  excludedAttributes A multi-valued list of strings indicating the names of
  resource attributes to be removed from the default set of attributes to
  return. This parameter SHALL have no effect on attributes whose schema
  "returned" setting is "always" (see Sections 2.2 and 7 of [RFC7643]).
summary: excludedAttributes removes attributes from the default set only, so an attribute that is always returned, such as id, stays in the response.
aliases:
  - excludedAttributes
  - excludedAttributes=id
  - returned always
  - minimum attribute set
---
## What this requires

RFC 7644 Section 3.4.2.5 defines the parameter under the term `excludedAttributes`: "A multi-valued list of strings indicating the names of resource attributes to be removed from the default set of attributes to return. This parameter SHALL have no effect on attributes whose schema "returned" setting is "always" (see Sections 2.2 and 7 of [RFC7643])."

`returned` is a characteristic of each attribute in the schema. RFC 7643 Section 2.2 describes the value `always`: "The attribute is always returned, regardless of the contents of the "attributes" parameter. For example, "id" is always returned to identify a SCIM resource." So `excludedAttributes=id,displayName` removes `displayName` and leaves `id`. The request is not an error. The part that names an always-returned attribute has no effect, and the rest is applied. Section 3.9 states the result: "When specified, each resource returned MUST contain the minimum set of resource attributes."

## Why it exists

A representation without its `id` cannot be used. The client could not tell which resource it had, or build the URI for a later GET, PATCH or DELETE. The rule means that no choice of parameters can produce such a response. It also spares the client a check. A client that builds its exclusion list from configuration need not know which attributes the service provider marks as `always`, because naming one does no harm.

## What non-compliance looks like

A client sends `GET /Users?excludedAttributes=id,meta` with a list of names an administrator typed. The service provider removes what it was told to remove and returns Users with no `id`. The client stores them, and its next update goes to `/Users/` followed by nothing. Another service provider answers 400 because `id` cannot be excluded, and the whole synchronisation stops over a parameter that should have had no effect.

## How ProtocolSoup tests it

`apply` in `query.go` copies the resource and deletes each excluded path from the copy. It first looks up the attribute's definition with `locate` from `schema.go`, and skips the path when `Returned` is `always`. The same check applies to an excluded sub-attribute. The definitions in `schema.go` give `always` to `id` and to `schemas`.

`TestAttributesToReturn` in `query_test.go` retrieves a User with `excludedAttributes=emails,id,meta,name.familyName`. It asserts that `id` is still in the representation, that `emails` and `meta` are not, that `name` holds `givenName` alone, and that `userName`, which was not named, is there.

The captured passing exchange is `always-returned-attribute-not-excluded`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It retrieves a User it created with `excludedAttributes=id,displayName`. `id` is always returned: the representation still has the `id`, and it has no `displayName`. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange. The requirement says what the service provider does with the parameter, and no request a client sends is refused under it.
