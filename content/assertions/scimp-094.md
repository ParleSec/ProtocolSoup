---
id: scimp-094
name: The service provider defines its bulk limits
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
    sections: ["3.7.4"]
assertion_text: >-
  The service provider MUST define the maximum number of operations and
  maximum payload size a client may send in a single request.
summary: A SCIM service provider sets a maximum number of operations and a maximum payload size for one bulk request.
aliases:
  - maxOperations
  - maxPayloadSize
  - ServiceProviderConfig bulk
  - SCIM bulk limit
---
## What this requires

RFC 7644 Section 3.7.4: "The service provider MUST define the maximum number of operations and maximum payload size a client may send in a single request."

There are two limits and both need a value. The next sentence says where a client can find them: "These limits MAY be retrieved from the service provider configuration (see 'bulk' in Sections 5 and 8.5 of [RFC7643])." RFC 7643 Section 5 names the attributes. `maxOperations` is "An integer value specifying the maximum number of operations. REQUIRED." and `maxPayloadSize` is "An integer value specifying the maximum payload size in bytes. REQUIRED." The published values have to be the ones the service provider enforces.

## Why it exists

A bulk request turns one HTTP request into an amount of work the client chooses. Without a limit, one client can occupy the service provider with a single call. Without a published limit, a client can only find the boundary by failing. With both numbers it can split a large import into jobs that will be accepted. Two limits are needed because either can be reached first: a thousand small DELETE operations are a short body, and a few large Groups are a long one.

## What non-compliance looks like

A service provider supports bulk and publishes neither limit. A client sends 5000 operations, and a proxy in front of the service provider cuts the connection, so the client does not know what was performed. Another service provider publishes a `maxOperations` of 1000 and refuses anything over 100, and a client that sized its jobs from the configuration fails on every one.

## How ProtocolSoup tests it

The limits are the constants `bulkMaxOperations`, 1000, and `bulkMaxPayloadSize`, 1048576 bytes, in `bulk.go`, and `handleBulk` enforces them. `GetServiceProviderConfig` in `discovery.go` publishes the same two numbers as `bulk.maxOperations` and `bulk.maxPayloadSize`.

`TestServiceProviderConfigAttributes` reads `/ServiceProviderConfig` and asserts that both attributes are JSON numbers equal to the constants `handleBulk` uses, so a change to one side alone fails the test. `TestBulkLimits` shows that the limits apply. It sends 1001 operations, and then a payload larger than 1048576 bytes, and asserts 413 for each with the limit and its value in the detail.

The captured passing exchange is `bulk-limits-defined`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, sends a GET to `/ServiceProviderConfig`. The `bulk` attribute of the response gives the largest number of operations and the largest payload size of one bulk request. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider returns, and no request a client sends is refused under it.
