---
id: scimp-099
name: attributes returns the minimum set and the attributes asked for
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
  attributes When specified, the default list of attributes SHALL be
  overridden, and each resource returned MUST contain the minimum set of
  resource attributes and any attributes or sub-attributes explicitly
  requested by the "attributes" parameter.
summary: With the attributes parameter, a SCIM response holds the attributes that are always returned and the ones the client named, in place of the default set.
aliases:
  - attributes query parameter
  - partial resource representation
  - "returned: always"
  - attributes=userName
  - sub-attribute selection
---
## What this requires

RFC 7644 Section 3.9: "attributes When specified, the default list of attributes SHALL be overridden, and each resource returned MUST contain the minimum set of resource attributes and any attributes or sub-attributes explicitly requested by the "attributes" parameter."

The section defines the minimum set: "The minimum set is composed of those attributes that have their "returned" characteristic set to "always" (see Section 2.2 of [RFC7643])." The `id` is one of them. The value of the parameter is "a comma-separated list of resource attribute names in standard attribute notation (Section 3.10) form (e.g., userName, name, emails)." A name may point at a sub-attribute, such as `name.givenName`, and then only that part of the complex attribute is returned. The parameter applies to any operation that returns a resource, not only to GET.

## Why it exists

A client that reconciles thousands of Users may need two attributes of each. The parameter keeps the rest off the wire, which saves transfer and also keeps personal data away from a client that has no use for it. The minimum set protects the client from its own request: a resource returned without its `id` could not be updated or deleted afterwards, so the `id` comes back whether or not it was named.

## What non-compliance looks like

A client asks for `attributes=userName` and gets the full User, with addresses and phone numbers, because the service provider adds the named attributes to the default set where it should replace it. Another service provider returns `userName` and nothing else, and the client has a list of names with no `id` to act on. A third treats `name.givenName` as an unknown attribute and leaves out `name` altogether.

## How ProtocolSoup tests it

`projectionOf` in `query.go` parses the parameter, and the `apply` method of `projection` builds the representation. It starts from an empty object, adds the common attributes that `schema.go` marks as always returned, `schemas` and `id`, and then adds each attribute or sub-attribute the client named. An attribute whose `returned` is `never` is left out even when it is named.

`TestAttributesToReturn` asserts that a GET with `attributes=userName` returns exactly `id`, `schemas` and `userName`. A request for `name.givenName`, `emails.value` and the enterprise extension's `department` returns only those sub-attributes beside the minimum set. The parameter is also checked on a filtered list, on a POST to `/Users/.search` and on the response to a PATCH. The test also covers `excludedAttributes`, and asserts 400 for a request that sends both parameters, which the RFC calls mutually exclusive.

The captured passing exchange is `attributes-asked-for`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, retrieves a User it created with `attributes=name.givenName`. The representation has the `id`, which is always returned, and `name.givenName`, and it has neither `name.familyName` nor `displayName`. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
