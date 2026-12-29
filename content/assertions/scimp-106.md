---
id: scimp-106
name: A path with no version uses the most recent version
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
    sections: ["3.13"]
assertion_text: >-
  When omitted, service providers SHOULD perform the operation using the most
  recent SCIM protocol version supported by the service provider.
summary: A request whose path has no version segment is performed with the most recent SCIM version the service provider supports.
aliases:
  - SCIM URL without v2
  - default protocol version
  - omitted version identifier
  - Base URI version segment
---
## What this requires

RFC 7644 Section 3.13 makes the version segment optional: "The Base URL MAY be appended with a version identifier as a separate segment in the URL path." It then covers a request that has none: "When omitted, service providers SHOULD perform the operation using the most recent SCIM protocol version supported by the service provider."

A service provider therefore answers at the unversioned path as well as at the versioned one, and the unversioned path follows the latest version it supports. It performs the operation. Every rule of that version applies to the request, including authorization, validation and error format.

## Why it exists

A client configured with a Base URI that lacks the segment has said nothing about the version, so the service provider has to choose, and the rule makes the choice predictable. RFC 7643 relies on the two forms naming one resource when it compares URIs: "URIs for SCIM resources with an API version SHALL be considered comparable to URIs without a version or with a different version." A client that stored an unversioned URI can still find its resource there.

## What non-compliance looks like

An administrator enters `https://example.com/scim` as the Base URI. The client sends `GET /scim/Users` and gets 404 because the service provider routes only `/scim/v2`, and the connection test fails with nothing to say that the segment is missing. In a worse case the unversioned path still leads to an old version, and the client gets responses in a format it does not expect.

## How ProtocolSoup tests it

`RegisterRoutes` in `plugin.go` mounts one router twice, at `/scim/v2` and at `/scim`. A path with no version segment reaches the same handlers behind the same access token check. The URIs the service provider issues, in `meta.location` and the `Location` header, always carry `v2`.

`TestProtocolVersionInThePath` creates a User with `POST /scim/Users` and asserts 201 and a `Location` under `/scim/v2/Users/`. It retrieves that User at `/scim/Users/{id}` and asserts 200, and gets `/scim/ServiceProviderConfig` without credentials and asserts 200. It also asserts 401 for `GET /scim/Users` without credentials and a 404 SCIM error for `/scim/NoSuchEndpoint`. The first part of the test covers versions other than 2, which are refused.

The captured passing exchange is `no-version-in-the-path`. The conformance client, with an access token for the seeded SCIM client, sends a GET for a User it created with no version segment in the path. The service provider performs the request with version 2 and answers 200 with the User, whose `meta.location` carries the `v2` segment. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
