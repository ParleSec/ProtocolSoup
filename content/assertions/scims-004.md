---
id: scims-004
name: A reference attribute value is an absolute or relative URI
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
    sections: ["2.3.7"]
assertion_text: >-
  The value MUST be the absolute or relative URI of the target resource.
summary: The value of a SCIM reference attribute, such as profileUrl or a $ref, is the absolute or relative URI of the resource it points to.
aliases:
  - reference attribute
  - profileUrl
  - $ref
  - relative URI in SCIM
  - invalidValue
---
## What this requires

RFC 7643 Section 2.3.7: "The value MUST be the absolute or relative URI of the target resource."

The target need not be a SCIM resource: "A resource MAY be a SCIM resource, an external link to a resource (e.g., a photo), or an identifier such as a URN." In a User, `profileUrl`, the `value` of `photos` and the `$ref` of the enterprise extension's `manager` are references a client supplies. Each has to be a URI by the syntax of RFC 3986, so a space or a quotation mark in it must be percent-encoded.

A relative URI has a defined base: "the base URI for relative URI resolution MUST include all URI components and path segments up to, but not including, the Endpoint URI (the SCIM service provider root endpoint)". With a base of `https://example.com/v2/`, the RFC's own example resolves `Users/2819c223-7f76-453a-919d-413861904646` to that User.

## Why it exists

A reference exists to be followed. A client that reads one hands it to an HTTP library or resolves it against the base URI, and both operations are defined only for URIs. Free text in the attribute, such as a file name with spaces or a display name, gives the reader a string it cannot resolve. The type also decides comparison. Section 2.3.7 says "A reference is case exact.", so two implementations compare references character by character, which works only if both write the target in the same syntax.

## What non-compliance looks like

A client sends `"profileUrl":"https://example.com/profile of babs"`. A service provider that treats the attribute as plain text stores it and answers 201. A second client then reads the User. Its URI parser throws an error, or its HTTP library encodes the spaces in its own way and requests a different address from the one a third client requests.

## How ProtocolSoup tests it

`checkUserValues` in `values.go` applies `isURIReference` to `profileUrl`, to each `photos` value and to the manager's `$ref`. The function accepts only the characters RFC 3986 allows, requires two hexadecimal digits after each `%`, and then parses the value. A value that fails is refused with 400 `invalidValue`. The check is one of syntax: the service provider does not fetch the target.

`TestReferenceValuesAreURIs` posts three Users with a broken reference: a `profileUrl` with a space, a photo whose URI contains `%zz`, and a manager `$ref` that contains a quotation mark. It asserts 400 `invalidValue` for each. A fourth User has an absolute `profileUrl`, a relative photo URI and a photo given as a URN. The test asserts 201 and the `profileUrl` returned as sent.

The captured passing exchange is `reference-is-a-uri`. The conformance client creates a User with POST whose `profileUrl` is an absolute URI and whose photo value is a relative one. The service provider answers 201 and returns both. The captured failing exchange is `reference-with-a-space`. The conformance client sends a POST to `/Users` whose `profileUrl` holds a space, which no URI does. The service provider answers 400 with the `scimType` `invalidValue`. The token requests and the clean-up are not recorded.
