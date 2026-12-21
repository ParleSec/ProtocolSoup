---
id: atjwt-010
name: sub claim present in a JWT access token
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
  sub REQUIRED - as defined in Section 4.1.2 of [RFC7519].
summary: A JWT access token carries sub, the subject the token was issued about.
aliases:
  - sub claim access token
  - access token subject
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the subject begins: "sub REQUIRED - as defined in Section 4.1.2 of [RFC7519]."

RFC 7519 defines `sub` as the principal that is the subject of the JWT. The profile then says who that is for each kind of grant: the resource owner when one takes part, the client when none does. Those two recommendations are separate requirements (ATJWT-014 and ATJWT-015). This one is only that the claim is always present.

## Why it exists

Section 6 states what the claim gives a resource server: "This profile mandates the presence of the "sub" claim in every JWT access token, making it possible for resource servers to rely on that information for correlating incoming requests with data stored locally for the authenticated principal."

An API that stores data per user or per service needs a stable key to find it by. With `sub` always present it never has to branch on whether the token has one.

## What non-compliance looks like

An authorization server issues client credentials tokens with no `sub`, on the reasoning that there is no user. An API that keys its records on `sub` fails with a null reference for every machine caller.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200. `TestAccessTokenSubjectIsTheClientOrTheResourceOwner` checks the value for both grants.

The captured passing exchange is `sub-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. It carries a `sub` claim. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
