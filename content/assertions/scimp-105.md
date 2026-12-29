---
id: scimp-105
name: A version in the path is served or the request is rejected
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
    sections: ["3.13"]
assertion_text: >-
  When specified, service providers MUST perform the operation using the
  desired version or reject the request.
summary: A service provider that receives a request with a version segment in the path performs it with that SCIM version or rejects it.
aliases:
  - invalidVers
  - /v1/Users
  - SCIM version in URL path
  - unsupported protocol version
---
## What this requires

RFC 7644 Section 3.13 lets a client name the protocol version as a segment of the URL path: "If specified, the version identifier MUST appear in the URL path immediately preceding the resource endpoint and conform to the following scheme: the character 'v' followed by the desired SCIM version number, e.g., a version 'v2' User request is specified as /v2/Users." The service provider then has two choices: "When specified, service providers MUST perform the operation using the desired version or reject the request."

Serving the request with some other version is not one of them. For the rejection, Table 9 defines the `scimType` `invalidVers`, a detail error type of a 400 response: "The specified SCIM protocol version is not supported (see Section 3.13)."

## Why it exists

SCIM versions differ in their schema URIs, message formats and error bodies. A client that names a version has built its request for that version and will read the response by the same rules. If the service provider quietly used another one, a request could be accepted with some of its attributes ignored, and neither side would know. A rejection costs one request and tells the client exactly what to change.

## What non-compliance looks like

A client written for an earlier version sends `POST /v1/Users`. The service provider strips the segment, handles the body as version 2, skips the members it does not recognise and answers 201. The client believes a complete account exists. Another service provider answers `/v1/Users` with a bare 404, which the client reads as a wrong Base URI or a missing resource, not as a version it cannot use.

## How ProtocolSoup tests it

`RegisterRoutes` in `plugin.go` mounts the SCIM endpoints at `/scim/v2` and routes any other path segment made of `v` and a number to `handleUnsupportedVersion`. That function, in `handlers.go`, answers 400 with the `scimType` `invalidVers` and a `detail` that names the version asked for and says v2 is the one served.

`TestProtocolVersionInThePath` sends a GET to `/scim/v1/Users`, `/scim/v3/ServiceProviderConfig`, `/scim/v1` and `/scim/v2.1/Users`. It asserts 400, `invalidVers` and a `status` of `400` for each. The rest of the test covers paths with no version segment.

The captured passing exchange is `version-two-in-the-path`. The conformance client, with an access token for the seeded SCIM client, retrieves a User it created at its URI, whose path carries the version segment `v2` before the resource endpoint, and the service provider answers 200. The captured failing exchange is `another-version-in-the-path`. The client sends a GET for a User it created with the version segment `v1` in the path. The service provider serves version 2 only, and it answers 400 with the `scimType` `invalidVers`. In both, the token request and the requests that create and delete the User are not recorded.
