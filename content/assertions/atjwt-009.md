---
id: atjwt-009
name: aud claim present in a JWT access token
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
  aud REQUIRED - as defined in Section 4.1.3 of [RFC7519].
summary: A JWT access token carries aud, the resource it was issued for.
aliases:
  - aud claim access token
  - access token audience
  - resource indicator audience
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the audience reads: "aud REQUIRED - as defined in Section 4.1.3 of [RFC7519]."

RFC 7519 defines `aud` as the recipients the JWT is intended for. In this profile the value is a resource indicator: an identifier for the resource server the token may be used at. Section 3 says how the authorization server chooses it, from the `resource` parameter of the request or from a default.

## Why it exists

An access token that names no audience is good at every resource server that trusts the issuer. A token a user granted to a calendar client could then be replayed by the calendar API against the payments API. The audience confines each token to the resource it was requested for, and Section 4 has every resource server refuse a token that does not name it.

## What non-compliance looks like

An authorization server omits `aud`, or sets it to the client's own `client_id` as an ID Token would. Resource servers either skip the audience check or cannot pass it, and in practice they skip it.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. The audience comes from `tokenAudience` in `backend/internal/protocols/oauth2/resource.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200. `TestClientCredentialsTokenNamesTheResourceAndTheClient` checks `aud` on a client credentials token and in the introspection response for it.

The captured passing exchange is `aud-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `aud` claim is the resource indicator of `/oauth2/resource`. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
