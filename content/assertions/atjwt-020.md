---
id: atjwt-020
name: Default resource indicator in aud when no resource is requested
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
    sections: ["3"]
assertion_text: >-
  If the request does not include a "resource" parameter, the
  authorization server MUST use a default resource indicator in the "aud"
  claim.
summary: When the request names no resource, the authorization server puts a default resource indicator in aud.
aliases:
  - default resource indicator
  - default audience
  - aud without resource parameter
---
## What this requires

Section 3: "If the request does not include a "resource" parameter, the authorization server MUST use a default resource indicator in the "aud" claim."

Most OAuth clients never send `resource`. The token still has to carry `aud`, because the claim is REQUIRED, and the value still has to be a resource indicator: an identifier of a resource server. The authorization server chooses it.

## Why it exists

Without this rule a server would have two ways to break the audience check: leave `aud` out when no resource was named, or fill it with something that is not a resource, such as the client identifier or the issuer. Either way a resource server following Section 4 could not validate ordinary tokens. A default keeps every token confined to a resource, whether or not the client knew to ask.

## What non-compliance looks like

An authorization server sets `aud` only when `resource` is present. Tokens from clients that do not send it have no audience, and the API team makes the audience check optional to keep those clients working.

## How ProtocolSoup tests it

`tokenAudience` in `backend/internal/protocols/oauth2/resource.go` chooses the audience. With no `resource` parameter it uses the resource that defines the requested scope, and `/oauth2/resource` when the scope names no other. `TestClientCredentialsTokenNamesTheResourceAndTheClient` requests `api:read` with no `resource` and checks that `aud` is the identifier of `/oauth2/resource`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange, `default-resource-indicator`, requests a client credentials token as `machine-client` for `api:read` with no `resource` parameter. Its `aud` is the resource indicator of `/oauth2/resource`. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
