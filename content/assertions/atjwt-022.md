---
id: atjwt-022
name: invalid_scope when scope values refer to different resources
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - client
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["3"]
assertion_text: >-
  If the values in the "scope" parameter refer to different default
  resource indicator values, the authorization server SHOULD reject the
  request with "invalid_scope" as described in Section 4.1.2.1 of
  [RFC6749].
summary: A request whose scope values point at different default resources is refused with invalid_scope.
aliases:
  - invalid_scope different resources
  - scope values of two resources
  - mixed scope request
---
## What this requires

Section 3: "If the values in the "scope" parameter refer to different default resource indicator values, the authorization server SHOULD reject the request with "invalid_scope" as described in Section 4.1.2.1 of [RFC6749]."

When the audience is inferred from scope, one request can ask for values that belong to two resources. There is then no single default audience. The profile's answer is to refuse the request, with the standard OAuth error for a bad scope.

## Why it exists

The alternatives are both worse. Issuing a token with two audiences makes its scope ambiguous, which Section 3 forbids outright. Picking one resource and dropping the other's scope values gives the client a token that silently does less than it asked for. A refusal with `invalid_scope` tells the client what is wrong, and it can ask for one token per resource.

## What non-compliance looks like

A client requests `scope=api:read scim.read`. The authorization server issues a token for the API resource with both values in `scope`. The SCIM value has no meaning there, and the client's later SCIM call fails its audience check with nothing to say why.

## How ProtocolSoup tests it

`tokenAudience` in `backend/internal/protocols/oauth2/resource.go` refuses scope values of more than one resource. `TestTokenEndpointRejectsScopesOfDifferentResources` registers a client for `api:read` and `ssf.read`, requests both in one client credentials request, and checks the answer is 400 with `error` `invalid_scope`. `TestSCIMClientCredentialsTokenNamesTheSCIMResource` does the same with `api:read scim.read`.

The captured passing exchange, `scope-values-of-one-resource`, requests `api:read api:write` as `machine-client`. Both values belong to `/oauth2/resource` and the token is issued for it. There is no failing exchange. No seeded client is registered for scope values of two resources, so a request for both would be refused for the unregistered value before this rule is reached. The self-tests register such a client and cover the refusal.
