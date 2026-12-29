---
id: scims-029
name: meta.location is the Content-Location response header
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
  location The URI of the resource being returned. This value MUST be the same
  as the "Content-Location" HTTP response header (see Section 3.1.4.2 of
  [RFC7231]).
summary: The meta.location of a returned SCIM resource is its URI, and the Content-Location response header carries the same value.
aliases:
  - meta.location
  - Content-Location
  - resource URI
  - Location header on 201
---
## What this requires

RFC 7643 Section 3.1 defines the `location` sub-attribute of `meta`: "location The URI of the resource being returned. This value MUST be the same as the "Content-Location" HTTP response header (see Section 3.1.4.2 of [RFC7231])."

A response that returns a resource names its URI twice, once in the body and once in the header, and the two are the same string. A service provider that builds one from its configured base URL and the other from the request's host will differ as soon as a proxy stands in front of it. The response to a creation has a third place. RFC 7644 Section 3.3: "The URI of the created resource SHALL include, in the HTTP "Location" header and the HTTP body, a JSON representation [RFC7159] with the attribute "meta.location"."

## Why it exists

`Content-Location` tells an HTTP client which resource the enclosed representation belongs to. That is useful when the request went elsewhere: a POST to `/Users` returns a User whose URI is not the one requested. The body repeats the value because the representation may be stored or passed on without its headers. If the two disagreed, HTTP software and SCIM software would file the same User under different URIs.

## What non-compliance looks like

A service provider behind a gateway answers a GET with `Content-Location: https://scim.example.com/v2/Users/2819c223` and a `meta.location` of `http://10.0.0.7:8080/v2/Users/2819c223`. The client stores the value from the body and sends its next PATCH to an address it cannot reach. A service provider that omits the header leaves the client nothing to compare `meta.location` with.

## How ProtocolSoup tests it

`describeUser` and `describeGroup` in `handlers.go` set `meta.location` from the configured base URL and the resource's `id`. `writeResource` writes every response that returns a single User or Group, and copies that value to `Content-Location`, and to `Location` on a 201. `writeDiscovered`, in the same file, does the same for the `ServiceProviderConfig`, a single `ResourceType` and a single `Schema`: it sends their `meta.location` as `Content-Location`.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and asserts that `meta.location` is the service provider's `/Users/` URI with the issued `id`, and that both `Location` and `Content-Location` equal it. It then sends a GET to that location and asserts 200 with the same `Content-Location`. `TestReplacingAUserKeepsItsIdentityAndCreationTime` replaces a User with PUT and asserts that the `Content-Location` of the 200 response equals the `meta.location` in its body. `TestDiscoveryResourcesNameTheirLocation` sends a GET for the `ServiceProviderConfig`, for each of the two resource types and for each of the three schemas. It asserts 200, and that `Content-Location` and `meta.location` both equal the URI requested.

The captured passing exchange is `location-equals-content-location`. The conformance client, with an access token for the seeded SCIM client, retrieves a User it created. The `meta.location` of the User is the value of the `Content-Location` header of the response. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
