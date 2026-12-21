---
id: atjwt-017
name: Every scope string has meaning for the resource in aud
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - resource-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.2.3"]
assertion_text: >-
  All the individual scope strings in the "scope" claim MUST have meaning
  for the resources indicated in the "aud" claim.
summary: Every scope value in a JWT access token means something at the resource its aud claim names.
aliases:
  - scope and audience
  - scope meaning for resource
  - scope aud correlation
---
## What this requires

Section 2.2.3: "All the individual scope strings in the "scope" claim MUST have meaning for the resources indicated in the "aud" claim."

Scope values are defined by resources. `scim.read` means something to a SCIM service provider and nothing to a calendar API. The rule is that a token never carries a scope value the resource in its audience does not define.

## Why it exists

A scope value is only a string, and two resources can use the same string for different things. A token whose audience is one API and whose scope includes another API's value is unclear about what it grants, and a resource server may read the stray value in its own terms.

Section 5 describes the risk: "if a request includes multiple resource indicators, the authorization server should ensure that each scope string included in the resulting JWT access token, if any, can be unambiguously correlated to a specific resource among the ones listed in the "aud" claim."

## What non-compliance looks like

An authorization server copies the whole requested scope into every token, whatever the audience. A token for the reporting API carries `admin`, a value defined by the user-management API, and the reporting API has its own, weaker, meaning for `admin`.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues tokens for three resources: `/oauth2/resource` (`api:read`, `api:write`), the SSF Transmitter (`ssf.read`, `ssf.manage`) and the SCIM service provider (`scim.read`, `scim.write`). `scopeResource` maps each scope value to the one resource that defines it, and `tokenAudience` refuses a request whose scope and audience disagree.

`TestAccessTokenScopeBelongsToTheResourceItsAudienceNames` requests a token for each resource and checks that every value in its `scope` claim maps to the resource in its `aud`. `TestTokenEndpointResourceParameter` checks that a request for `api:read` with a `resource` parameter naming the SSF Transmitter is refused with `invalid_target`.

The captured passing exchange, `scope-belongs-to-the-audience`, requests one token as `machine-client` for `api:read` and one as `scim-client` for `scim.read`, and checks each token's scope against its audience. There is no failing exchange under this row: the server does not issue a token whose scope has no meaning at its audience. The request that would need one is refused, and ATJWT-019 shows that refusal.
