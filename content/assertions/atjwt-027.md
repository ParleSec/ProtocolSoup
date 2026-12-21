---
id: atjwt-027
name: iss claim exactly matches the expected issuer identifier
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
  The issuer identifier for the authorization server (which is typically
  obtained during discovery) MUST exactly match the value of the "iss"
  claim.
summary: A resource server accepts a JWT access token only when its iss claim is exactly the issuer identifier it expects.
aliases:
  - iss check resource server
  - issuer validation access token
  - exact issuer match
---
## What this requires

Section 4: "The issuer identifier for the authorization server (which is typically obtained during discovery) MUST exactly match the value of the "iss" claim."

The resource server knows which authorization server it trusts, by its issuer identifier. The claim has to be that string, exactly. A trailing slash, a different path or a different host is a different issuer.

## Why it exists

Keys can be shared. Two issuers on one host, or two tenants of one product, may sign with keys from the same JWK Set. A signature that verifies then says only that one of them issued the token. The issuer claim says which, and an exact comparison is what keeps a token from one tenant out of another tenant's API.

## What non-compliance looks like

A resource server checks that `iss` starts with `https://login.example/`. A token from the tenant `https://login.example/attacker` passes, signed by keys the server trusts for every tenant.

## How ProtocolSoup tests it

Two issuers share the ProtocolSoup origin and its signing keys: the authorization server at `/oauth2` and the OpenID Provider at the origin. `/oauth2/resource` expects the first and the UserInfo endpoint expects the second.

`TestValidateAccessTokenRunsEachRFC9068Check` calls the validator directly with one token for each failure and checks that the named check is the one that fails, here `iss` for a token validated against an issuer that differs by a path. `TestProtectedResourceRejectsJWTsThatAreNotItsAccessTokens` presents an access token of the origin issuer at `/oauth2/resource` and gets 401 `invalid_token`. `TestOIDCAccessTokenFollowsRFC9068` checks that the OpenID Provider's tokens name the origin and are accepted at UserInfo.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. The failing one, `token-of-another-issuer`, presents a `machine-client` token of the `/oauth2` issuer to `GET /oidc/userinfo`. The signature verifies, since the two issuers share keys, and UserInfo refuses the token because its `iss` is not the OpenID Provider's.
