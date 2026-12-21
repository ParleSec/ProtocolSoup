---
id: atjwt-019
name: No JWT access token when its authorization would be ambiguous
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - resource-server
  - client
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 9068
    sections: ["3"]
assertion_text: >-
  The authorization server MUST NOT issue a JWT access token if the
  authorization granted by the token would be ambiguous.
summary: An authorization server issues no JWT access token when it would be unclear what the token authorizes.
aliases:
  - ambiguous authorization
  - invalid_target
  - multiple resource indicators
  - scope across resources
---
## What this requires

Section 3: "The authorization server MUST NOT issue a JWT access token if the authorization granted by the token would be ambiguous."

A token is ambiguous when a resource server cannot tell which of its scope values apply to it. The typical case is a token with several audiences, or a scope value paired with an audience that does not define it. The profile does not list every case. It makes the authorization server responsible for refusing the request when the result would be unclear.

## Why it exists

Section 5 describes the risk: "if a request includes multiple resource indicators, the authorization server should ensure that each scope string included in the resulting JWT access token, if any, can be unambiguously correlated to a specific resource among the ones listed in the "aud" claim."

A JWT access token is read by the resource server alone, with no chance to ask what was meant. If scope `read` came from a request that named two resources, each of them will take `read` as its own. The only place to stop that is where the token is made.

## What non-compliance looks like

A client requests `resource=A&resource=B&scope=read write`, intending to read A and write B. The authorization server issues one token with both audiences and both values. B accepts it for reading, and A accepts it for writing.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues each token for exactly one resource. `tokenAudience` refuses a request that names more than one `resource`, or a `resource` whose scope values belong elsewhere, with `invalid_target`, and refuses scope values of different resources with `invalid_scope`.

`TestTokenEndpointResourceParameter` checks the `invalid_target` refusals, among them two resources in one request and a scope with no meaning at the named resource. `TestTokenEndpointRejectsScopesOfDifferentResources` registers a client for `api:read` and `ssf.read` and checks that a request for both is refused with `invalid_scope`.

The captured passing exchange, `one-resource-one-audience`, requests `api:read` with a `resource` parameter naming `/oauth2/resource` and receives a token with that one audience and that one scope. The failing one, `scope-of-one-resource-at-another`, requests `api:read` with the SCIM service provider as the `resource`, and is refused with `invalid_target`.
