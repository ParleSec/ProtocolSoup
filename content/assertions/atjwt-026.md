---
id: atjwt-026
name: Resource server rejects a token whose typ is not at+jwt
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
  The resource server MUST verify that the "typ" header value is "at+jwt"
  or "application/at+jwt" and reject tokens carrying any other value.
summary: A resource server rejects any token whose typ header is not at+jwt or application/at+jwt.
aliases:
  - typ check resource server
  - ID Token as access token
  - refresh token as access token
---
## What this requires

Section 4 lists the checks a resource server makes. The first: "The resource server MUST verify that the "typ" header value is "at+jwt" or "application/at+jwt" and reject tokens carrying any other value."

Both spellings of the media type are accepted. Anything else is refused: `JWT`, a missing header, the type of some other kind of token.

## Why it exists

Section 5 explains the purpose: "The explicit typing required in this profile, in line with the recommendations in [RFC8725], helps the resource server to distinguish between JWT access tokens and OpenID Connect ID Tokens."

An ID Token and an access token from the same server are signed by the same keys and share most claims. Without a type, a resource server that checks only signature, issuer and expiry accepts an ID Token as if it granted access.

The same holds for any other JWT the authorization server signs: a refresh token, a logout token, a signed response. Each verifies under the server's keys. The type is what says this one is an access token.

## What non-compliance looks like

A resource server verifies the signature, `iss` and `exp` and nothing else. A user's ID Token, which the client holds legitimately, is sent in the `Authorization` header and the API serves the request.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceRejectsJWTsThatAreNotItsAccessTokens` signs five tokens with the authorization server's own key and presents each: a refresh token, an ID Token, an access token typed `JWT`, an access token from another issuer, and one whose audience names another resource. All five are answered 401 `invalid_token`, and a token of this profile is then accepted. `TestValidateAccessTokenRunsEachRFC9068Check` calls the validator directly with one token for each failure and checks that the named check is the one that fails, here `typ`.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. The failing one, `refresh-token-as-an-access-token`, obtains tokens as `demo-app` and presents the refresh token as a Bearer token. It is a JWT this server signed, its `typ` is not `at+jwt`, and the resource answers 401 `invalid_token`.
