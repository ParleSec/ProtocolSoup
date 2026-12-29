---
id: scims-048
name: ServiceProviderConfig gives the bulk limits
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
  bulk A complex type that specifies bulk configuration options. See Section
  3.7 of [RFC7644]. REQUIRED. supported A Boolean value specifying whether or
  not the operation is supported. REQUIRED. maxOperations An integer value
  specifying the maximum number of operations. REQUIRED. maxPayloadSize An
  integer value specifying the maximum payload size in bytes. REQUIRED.
summary: ServiceProviderConfig says whether bulk requests are supported and gives the most operations and the most bytes one request may carry.
aliases:
  - bulk.maxOperations
  - maxPayloadSize
  - bulk limits
  - 413 Payload Too Large
---
## What this requires

RFC 7643 Section 5 defines the attribute and its three sub-attributes: "bulk A complex type that specifies bulk configuration options. See Section 3.7 of [RFC7644]. REQUIRED. supported A Boolean value specifying whether or not the operation is supported. REQUIRED. maxOperations An integer value specifying the maximum number of operations. REQUIRED. maxPayloadSize An integer value specifying the maximum payload size in bytes. REQUIRED."

All three are returned, and the limits are JSON integers. They are also the limits the service provider applies. RFC 7644 Section 3.7.4 says "The service provider MUST define the maximum number of operations and maximum payload size a client may send in a single request." It continues: "If either limit is exceeded, the service provider MUST return HTTP response code 413 (Payload Too Large)." The response also has to name the limit: "The returned response MUST specify the limit exceeded in the body of the error response."

## Why it exists

A bulk request can hold a large number of operations, and a service provider cannot take an unlimited one. The client that builds the request has to split its work into requests that fit, and it can do that only if it knows both numbers beforehand. Either one can be reached first: many small deletions reach `maxOperations`, and a few Groups with long member lists reach `maxPayloadSize`. Without published limits a client picks a size, is refused, halves it and tries again, and it sends the full payload each time to learn one number.

## What non-compliance looks like

A service provider returns `bulk` with `supported` `true` and no limits. A client sends 5,000 operations and gets a 413 that names no limit, so it cannot tell whether to send fewer operations or smaller ones. Another service provider publishes a `maxOperations` of 1000 while a proxy in front of it cuts requests off at a smaller size than its `maxPayloadSize`. The client keeps to the published limits and is refused all the same.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` publishes `supported` as `true`, `maxOperations` as 1000 and `maxPayloadSize` as 1048576. `handleBulk` in `bulk.go` enforces both limits with the constants `bulkMaxOperations` and `bulkMaxPayloadSize`. It stops reading a body one byte past the size limit. It answers 413 for either limit, with a `detail` that names the limit and its value.

`TestServiceProviderConfigAttributes` retrieves the configuration and asserts that `bulk.supported` is a Boolean. It also asserts that the two published numbers equal the two constants `handleBulk` enforces, so the document and the behaviour cannot drift apart. `TestBulkLimits` sends one bulk request with 1001 operations and one whose payload is over 1048576 bytes. It asserts 413 for each, with a `status` of `413` and a `detail` that contains `maxOperations (1000)` or `maxPayloadSize (1048576)`. It also asserts 400 for a bulk request with no `schemas` and for one with no `Operations`.

The captured passing exchange is `bulk-options`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has a `bulk` attribute with a Boolean `supported` and the integers `maxOperations` and `maxPayloadSize`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
