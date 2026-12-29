---
id: scimp-112
name: A filter on a discovery endpoint is answered with 403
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["4"]
assertion_text: >-
  If a "filter" is provided, the service provider SHOULD respond with HTTP
  status code 403 (Forbidden) to ensure that clients cannot incorrectly assume
  that any matching conditions specified in a filter are true.
summary: A service provider answers a filtered request to /Schemas or /ResourceTypes with 403, so a client cannot take an unfiltered list for a match.
aliases:
  - filter on /Schemas
  - filter on /ResourceTypes
  - 403 Forbidden discovery
  - discovery endpoint filter
---
## What this requires

RFC 7644 Section 4: "If a "filter" is provided, the service provider SHOULD respond with HTTP status code 403 (Forbidden) to ensure that clients cannot incorrectly assume that any matching conditions specified in a filter are true."

The sentence before it says that the query parameters of Section 3.4.2 are ignored on these endpoints. A filter is the exception to ignoring in silence. The service provider does not evaluate it, and it does not return the list either. It answers 403 with the error body of Section 3.12. The presence of the parameter decides the matter, whatever the filter says.

## Why it exists

The RFC gives the reason in the sentence itself. Ignoring `count` gives the client more than it asked for, and it can see that. Ignoring `filter` gives it a wrong answer that looks right. A response to a filtered query means that every resource in it matches, so a client that asks for schemas with a given name and gets a list reads the list as a match. A refusal leaves nothing to misread.

## What non-compliance looks like

A client checks for an extension with `GET /Schemas?filter=id eq "urn:example:hr"`. The service provider ignores the filter and returns its three schemas with a `totalResults` of 3. The client sees a non-zero total, concludes that the extension is supported, and starts to send its attributes with every User. The service provider then refuses those requests, or drops the values and answers 201.

## How ProtocolSoup tests it

`refuseDiscoveryFilter` in `handlers.go` checks whether the query string has a `filter` parameter, even an empty one, and answers 403 with a `detail` that says a filter is not applied to this endpoint. `handleResourceTypes` and `handleSchemas` both call it before they build their list. The error has no `scimType`.

`TestFilteredDiscoveryQueryIsForbidden` works on `/scim/v2/Schemas` and `/scim/v2/ResourceTypes` with a token that grants `scim.read`. It asserts 200 for a GET without a filter. It then sends the same GET with the filter `name eq "User"` and asserts 403 and a body whose `status` is the string `403`. The first request shows that the refusal comes from the filter and not from the token.

The captured failing exchange is `filter-on-a-discovery-endpoint`. The conformance client, with an access token for the seeded SCIM client, sends a GET to `/Schemas` with a filter. The service provider answers 403, so the client cannot take the list for the result of the filter. The token request is not recorded, and the access token is revoked afterwards. There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchange is that response.
