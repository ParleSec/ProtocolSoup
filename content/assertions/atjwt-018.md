---
id: atjwt-018
name: aud equals the resource parameter of the request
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["3"]
assertion_text: >-
  If the request includes a "resource" parameter (as defined in
  [RFC8707]), the resulting JWT access token "aud" claim SHOULD have the
  same value as the "resource" parameter in the request.
summary: When the request names a resource, the aud of the JWT access token has the same value as that resource parameter.
aliases:
  - resource parameter audience
  - RFC 8707 resource indicator
  - aud equals resource
---
## What this requires

Section 3: "If the request includes a "resource" parameter (as defined in [RFC8707]), the resulting JWT access token "aud" claim SHOULD have the same value as the "resource" parameter in the request."

RFC 8707 lets a client say which resource it wants a token for, as an absolute URI in the `resource` parameter. This profile ties the two together: what the client asked for is what the token's audience says.

## Why it exists

The client knows which API it is about to call. If it says so and the token's audience is something else, such as an internal alias, the resource server's audience check fails or has to be loosened. Using the same value means the client, the authorization server and the resource server all identify the resource by one string, and the resource server can compare `aud` with its own identifier exactly.

## What non-compliance looks like

An authorization server accepts `resource=https://api.example/v2` and issues a token whose `aud` is the fixed string `api`. The resource server, which expects its URL, rejects the token, and the fix that gets deployed is to stop checking the audience.

## How ProtocolSoup tests it

`tokenAudience` in `backend/internal/protocols/oauth2/resource.go` reads the `resource` parameter. `TestTokenEndpointResourceParameter` requests a client credentials token for `api:read` with `resource` set to the identifier of `/oauth2/resource` and checks that `aud` is that value. It then checks five requests that are refused with `invalid_target`: an unknown resource, a relative reference, a URI with a fragment, a resource the scope has no meaning at, and two resources at once.

The captured passing exchange, `aud-is-the-resource-parameter`, makes the first of those requests as `machine-client`. The failing one, `resource-this-server-issues-no-tokens-for`, asks for `https://rs.example/api`, a resource this server issues no tokens for, and is refused with `invalid_target`.
