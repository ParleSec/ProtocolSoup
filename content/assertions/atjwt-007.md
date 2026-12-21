---
id: atjwt-007
name: iss claim present in a JWT access token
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.2"]
assertion_text: >-
  iss REQUIRED - as defined in Section 4.1.1 of [RFC7519].
summary: A JWT access token carries iss, the issuer identifier of the authorization server that issued it.
aliases:
  - iss claim access token
  - access token issuer
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the first reads: "iss REQUIRED - as defined in Section 4.1.1 of [RFC7519]."

RFC 7519 defines `iss` as the principal that issued the JWT. In this profile it is the authorization server's issuer identifier, the same string the server publishes as `issuer` in its metadata.

## Why it exists

The issuer is how a resource server knows which keys to check the signature with and whether it trusts the token at all. Section 4 has the resource server compare the claim with the issuer identifier it expects, and that comparison has nothing to work on if the claim is missing. A resource server that accepts tokens from more than one authorization server needs it before it can do anything else.

## What non-compliance looks like

An authorization server leaves `iss` out because it is the only issuer in the deployment. A second environment is added later, both sign with keys the API trusts, and the API cannot tell a staging token from a production one.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200. `TestClientCredentialsTokenNamesTheResourceAndTheClient` covers the client credentials grant.

The captured passing exchange is `iss-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `iss` claim is the authorization server's issuer identifier. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
