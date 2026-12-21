---
id: atjwt-028
name: Token rejected when aud does not name the resource server
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - resource-server
  - authorization-server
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
    sections: ["4"]
assertion_text: >-
  The resource server MUST validate that the "aud" claim contains a
  resource indicator value corresponding to an identifier the resource
  server expects for itself. The JWT access token MUST be rejected if
  "aud" does not contain a resource indicator of the current resource
  server as a valid audience.
summary: A resource server rejects a JWT access token whose aud does not name that resource server.
aliases:
  - aud check resource server
  - audience validation
  - token for another resource
---
## What this requires

Section 4: "The resource server MUST validate that the "aud" claim contains a resource indicator value corresponding to an identifier the resource server expects for itself. The JWT access token MUST be rejected if "aud" does not contain a resource indicator of the current resource server as a valid audience."

Each resource server has an identifier for itself. A token is for it only if that identifier is in `aud`. A valid signature, the right issuer and a future expiry do not make up for a missing audience.

## Why it exists

An authorization server issues tokens for many resources with the same keys. Every one of them verifies at every resource server. The audience is the authorization server's statement of where a token may be used, and it only has effect if each resource server refuses tokens meant for the others. Otherwise any resource server that receives a token can spend it elsewhere.

## What non-compliance looks like

A resource server treats `aud` as informational. A token a user granted to a low-privilege reporting API is replayed, by that API or by anyone who reads its logs, against the administration API of the same issuer.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. It expects its own URL in `aud`. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceRejectsTokenForAnotherAudience` obtains a token for the SSF Transmitter from the token endpoint, confirms its `aud` is not `/oauth2/resource`, presents it there and gets 401 `invalid_token`. `TestValidateAccessTokenRunsEachRFC9068Check` calls the validator directly with one token for each failure and checks that the named check is the one that fails, here `aud`.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. The failing one, `token-for-another-resource`, obtains a token as `scim-client` for `scim.read`, whose `aud` names the SCIM service provider, and presents it to `GET /oauth2/resource`. The resource is not in the token's audience and answers 401 `invalid_token`.
