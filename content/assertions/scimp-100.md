---
id: scimp-100
name: excludedAttributes still returns the minimum set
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
    sections: ["3.9"]
assertion_text: >-
  excludedAttributes When specified, each resource returned MUST contain the
  minimum set of resource attributes.
summary: "A response to a request with excludedAttributes still carries every attribute whose returned characteristic is always, such as id, plus the default set less the attributes named."
aliases:
  - excludedAttributes
  - returned always
  - minimum attribute set
  - partial resource representation
---
## What this requires

RFC 7644 Section 3.9: "excludedAttributes When specified, each resource returned MUST contain the minimum set of resource attributes." The sentence after it says what else comes back: "Additionally, the default set of attributes minus those attributes listed in "excludedAttributes" is returned."

The same section defines the minimum set: "The minimum set is composed of those attributes that have their "returned" characteristic set to "always" (see Section 2.2 of [RFC7643])." A service provider therefore starts from the default representation, takes out what the client named, and leaves any attribute whose `returned` characteristic is `always`, even when the client named it. Section 3.4.2.5 says so directly: "This parameter SHALL have no effect on attributes whose schema "returned" setting is "always" (see Sections 2.2 and 7 of [RFC7643])." The parameter and `attributes` are mutually exclusive.

## Why it exists

`excludedAttributes` lets a client leave out what it does not need, such as the `members` of a large Group. The client still has to know which resource it is reading. `id` is what it puts in the URI of the next request and what it stores against its own record. If the service provider dropped `id` because a client listed it, or because of a slip in how the exclusion is applied, the client would hold a representation it could not tie to any resource.

## What non-compliance looks like

A client sends `GET /Users?excludedAttributes=id,emails` and gets a ListResponse whose Resources have no `id`. It cannot address any of them with a PATCH or DELETE. In the other direction, a service provider treats `excludedAttributes` as if it were `attributes` and returns only `id`, or ignores it and returns the attribute the client asked to be spared.

## How ProtocolSoup tests it

`projection.apply` in `query.go` copies the resource and deletes each excluded attribute or sub-attribute from the copy, skipping any whose definition has `Returned` set to `always`. `schema.go` gives `id` and `schemas` that setting in `commonAttributes`. `newProjection` refuses a request that carries both parameters.

`TestAttributesToReturn` retrieves a User with `excludedAttributes=emails,id,meta,name.familyName`. It asserts that `emails` and `meta` are gone, that `id` and `userName` are present, and that `name` holds `givenName` alone. The rest of the test covers the `attributes` parameter on a GET, a list, a POST query and a PATCH, and asserts 400 for a request with both parameters.

The captured passing exchange is `minimum-set-with-excluded-attributes`. The conformance client, with an access token for the seeded SCIM client, retrieves a User it created with `excludedAttributes=name`. The representation has the `id` and the rest of the default attributes, and it has no `name`. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
