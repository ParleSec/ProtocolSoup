---
id: scimp-101
name: An unsupported /Me alias is answered with 501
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.11"]
assertion_text: >-
  A service provider that does NOT support this feature SHOULD respond with
  HTTP status code 501 (Not Implemented).
summary: A service provider that does not support the /Me alias answers a request for it with 501 (Not Implemented).
aliases:
  - /Me endpoint
  - 501 Not Implemented
  - authenticated subject alias
  - SCIM Me alias
---
## What this requires

RFC 7644 Section 3.11 gives a client a shorthand: the path `/Me` under the Base URI is "a URI alias for the User or other resource associated with the currently authenticated subject for any SCIM operation." A service provider may answer in one of three ways, and the first is for one that has no such alias: "A service provider that does NOT support this feature SHOULD respond with HTTP status code 501 (Not Implemented)."

The other two are a 308 redirect to the resource, and processing the request directly with the permanent location in the `Location` header. A service provider that does neither has to recognise `/Me` as a path the specification defines and answer it as unsupported, for any method. The body is the error response of Section 3.12, with a `status` of `501`.

## Why it exists

The alias is optional for the service provider, so a client can only find out by asking. Without a distinct status it cannot read the answer. A 404 on `/Me` has a second meaning: the alias works, and the authenticated subject has no resource behind it. A client that takes it that way may go on to create a resource for the subject. A 501 says that the operation is not there at all, so the client falls back to the resource's own URI.

## What non-compliance looks like

A client sends `GET /Me` and gets 404 with a body that says a resource was not found. It concludes that the subject has not been provisioned and sends `POST /Users`, which is refused as a duplicate or makes a second account. Another service provider answers `/Me` with 200 and an empty body or a login page, which the client then fails to parse as a User.

## How ProtocolSoup tests it

This service provider does not offer the alias. `RegisterRoutes` in `plugin.go` routes `/Me` to `handleMe` for every method, behind the access token check, and `handleMe` in `handlers.go` writes `ErrNotImplemented`: status 501 with a SCIM error body.

`TestUnknownEndpointsAnswerWithSCIMErrors` sends `GET /scim/v2/Me` with a valid access token and asserts status 501 and a body that names the Error URI in `schemas`, has the string `501` as its `status` and carries a `detail`. The same test sends a GET to `/scim/v2/Widgets`, an endpoint that does not exist, and asserts 404, so the two cases are told apart.

The captured failing exchange is `me-alias-not-implemented`. The conformance client, with an access token for the seeded SCIM client, sends a GET to `/Me`, and the service provider answers 501. The token request is not recorded, and the access token is revoked afterwards. There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchange is that response.
