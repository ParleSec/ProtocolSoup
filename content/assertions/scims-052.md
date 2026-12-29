---
id: scims-052
name: ServiceProviderConfig says whether ETags are supported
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
  etag A complex type that specifies ETag configuration options. REQUIRED.
  supported A Boolean value specifying whether or not the operation is
  supported. REQUIRED.
summary: ServiceProviderConfig has an etag attribute whose Boolean supported tells a client whether resources carry entity-tags it can use in conditional requests.
aliases:
  - etag.supported
  - If-Match
  - If-None-Match
  - meta.version
---
## What this requires

RFC 7643 Section 5 defines the attribute and its one sub-attribute: "etag A complex type that specifies ETag configuration options. REQUIRED. supported A Boolean value specifying whether or not the operation is supported. REQUIRED."

The attribute is always returned. A `true` tells the client that the versioning of RFC 7644 Section 3.14 is available: resources come with an entity-tag, and the client can make requests conditional on it. That section sets the form: "When supported, SCIM ETags MUST be specified as an HTTP header and SHOULD be specified within the 'version' attribute contained in the resource's 'meta' attribute." A `false` tells the client that it cannot count on either.

## Why it exists

Two clients that update the same User can overwrite each other. The defence is a conditional request, and it works only if the service provider takes part. RFC 7644 Section 3.14 describes it: "If the service provider supports versioning of resources, the client MAY supply an If-Match header (Section 3.1 of [RFC7232]) for PUT and PATCH operations to ensure that the requested operation succeeds only if the supplied ETag matches the latest service provider resource". A service provider that ignores `If-Match` still answers 200, so the client believes it was protected. The declaration separates the two cases before anything is lost.

## What non-compliance looks like

A service provider returns `etag` with `supported` `true` and sends an `ETag` header, but never compares it. A client reads a User, another client disables that User, and the first sends its PUT with `If-Match` and the old entity-tag. The answer should be 412. It is 200, and the User is active again. Where the attribute is missing, a careful client may retrieve each resource before every update, and a careless one sends conditional headers that nothing evaluates.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` sets `etag.supported` to `true`. In `handlers.go`, `writeResource` sends `meta.version` as the `ETag` header, `notModified` evaluates `If-None-Match` on a retrieval, and `preconditionFailed` evaluates `If-Match` on a change.

`TestServiceProviderConfigAttributes` sends a GET to `/scim/v2/ServiceProviderConfig`, asserts 200, and asserts that `etag.supported` is a JSON Boolean. `TestServiceProviderConfigNamesWhatIsSupported` retrieves the same document and asserts that the value is `true`. `TestConditionalRetrieval` shows the entity-tag in use. It creates a User, takes the `ETag` from the response, and retrieves the User with `If-None-Match` three times: with that entity-tag, with its opaque value and no `W/` prefix, and with a list that contains it. Each is answered 304 with no body and the same `ETag`. A retrieval with a different entity-tag is answered 200.

The captured passing exchange is `etag-option`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has an `etag` attribute with a Boolean `supported`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
