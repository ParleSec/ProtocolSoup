---
id: scimp-011
name: The created resource's URI is in Location and meta.location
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
    sections: ["3.3"]
assertion_text: >-
  The URI of the created resource SHALL include, in the HTTP "Location" header
  and the HTTP body, a JSON representation [RFC7159] with the attribute
  "meta.location".
summary: The URI of a created resource is in the Location header of the 201 response and in meta.location in its body.
aliases:
  - meta.location
  - Location header
  - URI of the created resource
  - Content-Location
---
## What this requires

RFC 7644 Section 3.3: "The URI of the created resource SHALL include, in the HTTP "Location" header and the HTTP body, a JSON representation [RFC7159] with the attribute "meta.location"."

The sentence is awkward, and the example that follows it in the section shows what it asks for. The 201 response carries the URI of the new User in the `Location` header, and the JSON body has the same URI as the `location` sub-attribute of `meta`. A service provider sends both, with one value. RFC 7643 Section 3.1 adds a third place, for `meta.location`: "This value MUST be the same as the "Content-Location" HTTP response header (see Section 3.1.4.2 of [RFC7231])."

## Why it exists

The service provider issues the `id`, so before the response arrives the client does not know where the new resource is. The `Location` header is where HTTP puts the URI of something a POST created, and a general HTTP client finds it there. `meta.location` puts the URI inside the resource, so it stays with the representation when that is stored or handed to another component that never saw the headers. If the two differ, the client has two addresses for one resource and nothing to tell it which is right.

## What non-compliance looks like

A service provider answers 201 with no `Location` header. A client that takes the URI from the header has nowhere to send its next PATCH, and creates the User again. Another service provider builds the header from the public host name and `meta.location` from an internal one. The client that stores the header works, and the client that stores the body sends its later requests to a host it cannot reach. A third returns a `Location` of `/Users` with no `id` in it, and a DELETE sent there names no User.

## How ProtocolSoup tests it

`describeUser` in `handlers.go` sets `meta.location` to the base URI, `/Users/` and the `id` of the User, and `describeGroup` does the same for a Group. `writeResource` then copies that one value into the `Content-Location` header of the response and, for a 201, into the `Location` header. Header and body come from the same field, so they agree.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and asserts that `meta.location` is the service provider's base URI followed by `/Users/` and the `id` in the body. It asserts that `Location` and `Content-Location` both equal it. It then sends a GET to that location and asserts 200, a `Content-Location` with the same value, and the same representation as the creation returned.

The captured passing exchange is `location-header-and-meta-location`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with POST. The `Location` header of the 201 response and the `meta.location` of the User in its body are the same URI. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
