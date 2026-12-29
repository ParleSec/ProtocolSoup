---
id: scims-047
name: ServiceProviderConfig says whether PATCH is supported
protocols:
  - scim
use_cases:
  - user-provisioning
  - discovery
actors:
  - scim-service-provider
patterns:
  - back-channel
  - metadata-discovery
problem_domains:
  - provisioning
  - discovery
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["5"]
assertion_text: >-
  patch A complex type that specifies PATCH configuration options. REQUIRED.
  See Section 3.5.2 of [RFC7644]. supported A Boolean value specifying whether
  or not the operation is supported. REQUIRED.
summary: ServiceProviderConfig has a patch attribute whose Boolean supported tells a client whether it can change resources with HTTP PATCH.
aliases:
  - patch.supported
  - ServiceProviderConfig patch
  - SCIM PATCH support
  - 501 Not Implemented
---
## What this requires

RFC 7643 Section 5 defines the attribute and its one sub-attribute: "patch A complex type that specifies PATCH configuration options. REQUIRED. See Section 3.5.2 of [RFC7644]. supported A Boolean value specifying whether or not the operation is supported. REQUIRED."

Every service provider returns `patch` in its `ServiceProviderConfig`, with `supported` as a JSON `true` or `false`. A service provider without PATCH does not leave the attribute out. It says `false`. The string `"true"` is not a Boolean. The operation itself is a choice, as RFC 7644 Section 3.5.2 says: "HTTP PATCH is an OPTIONAL server function that enables clients to update one or more attributes of a SCIM resource using a sequence of operations to "add", "remove", or "replace" values."

## Why it exists

Because PATCH is optional, a client has to know which way to write before its first update. RFC 7644 Section 3.5.2 names this document as the place to look: "Clients may discover service provider support for PATCH by querying the service provider configuration (see Section 4)." The answer changes how the client works. With PATCH it can add one member to a Group in one small request. Without it, the client retrieves the whole resource, edits it and sends it back with PUT. A client that has to find out by trying does so against a live Group.

## What non-compliance looks like

A service provider returns a configuration with no `patch` attribute. One client takes the absence as a no and replaces a Group of many thousand members with PUT to add one. Another takes it as a yes, sends a PATCH and gets 501 for each change. A service provider that returns `true` and does not serve the method is worse. The client has no reason to use PUT, so its updates keep failing while the configuration says they should work.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` sets `patch.supported` to `true`, and `handleServiceProviderConfig` in `handlers.go` returns the document. The value matches the routes: PATCH is served for `/Users/{id}` and `/Groups/{id}`.

`TestServiceProviderConfigAttributes` sends a GET to `/scim/v2/ServiceProviderConfig` and asserts 200. For each of `patch`, `bulk`, `filter`, `changePassword`, `sort` and `etag` it asserts that `supported` is present and is a JSON Boolean. It also asserts the `schemas` value, the bulk and filter limits, and the required sub-attributes of `authenticationSchemes`. `TestServiceProviderConfigNamesWhatIsSupported` retrieves the same document and asserts the values: `supported` is `true` for `patch`, `bulk`, `filter`, `sort` and `etag`, and `false` for `changePassword`. The tests that send PATCH requests show that the operation works.

The captured passing exchange is `patch-option`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has a `patch` attribute with a Boolean `supported`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
