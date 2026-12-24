---
id: atjwt-029
name: Signature of every JWT access token validated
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
  - jwks
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  The resource server MUST validate the signature of all incoming JWT
  access tokens according to [RFC7515] using the algorithm specified in
  the JWT "alg" Header Parameter.
summary: A resource server checks the signature of every JWT access token it receives.
aliases:
  - signature validation access token
  - JWS verification resource server
  - tampered access token
---
## What this requires

Section 4: "The resource server MUST validate the signature of all incoming JWT access tokens according to [RFC7515] using the algorithm specified in the JWT "alg" Header Parameter."

Every token, every request. The check is the JWS verification of RFC 7515: recompute over the header and claims as received, with the algorithm the header names, and compare with the signature part.

## Why it exists

The claims of a JWT are plain base64url text. Anyone holding a token can decode it, change `scope` or `sub`, and encode it again. The signature is the only part they cannot produce. A resource server that skips verification, for some routes or behind some gateway, is trusting whoever sent the request to describe their own permissions.

## What non-compliance looks like

A resource server decodes the token to read its claims and never verifies it, because "the gateway already did". A request that reaches the service by another path carries a token the caller wrote themselves.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceRejectsUnsignedAndForgedTokens` takes a token the server issued and presents five altered forms: one with `alg` set to `none` and no signature, one with the end of the signature replaced, one signed again by a key that is not the server's, one that keeps the header naming the server's key over a signature another key made, and one signed by the server's own key with no `kid`. Each is answered 401 `invalid_token`, and the token as issued is then accepted. `TestValidateAccessTokenRunsEachRFC9068Check` calls the validator directly with one token for each failure and checks that the named check is the one that fails, here `signature`.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. The failing one, `altered-signature`, presents the same kind of token with the last four characters of its signature replaced. The signature no longer verifies and the resource answers 401 `invalid_token`.
