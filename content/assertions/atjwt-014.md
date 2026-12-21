---
id: atjwt-014
name: sub is the resource owner when one is involved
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
    sections: ["2.2"]
assertion_text: >-
  In cases of access tokens obtained through grants where a resource owner
  is involved, such as the authorization code grant, the value of "sub"
  SHOULD correspond to the subject identifier of the resource owner.
summary: When a resource owner takes part in the grant, the sub of the access token is that resource owner's subject identifier.
aliases:
  - sub resource owner
  - access token subject user
  - authorization code sub
---
## What this requires

The entry for `sub` in Section 2.2 continues: "In cases of access tokens obtained through grants where a resource owner is involved, such as the authorization code grant, the value of "sub" SHOULD correspond to the subject identifier of the resource owner."

When a person signed in and approved the request, the token is about that person. The subject is the identifier the authorization server uses for them, not the client that asked.

## Why it exists

Delegated access means the client acts for the user. A resource server deciding whose data to return needs the user, and `sub` is where the profile puts them. If the client were the subject, every user of an application would look the same to the API.

Section 5 warns about the two kinds of subject sharing one claim. If the client identifier is used as `sub`, "the authorization server should prevent clients from registering an arbitrary client_id value, as this would allow malicious clients to select the sub of a high-privilege resource owner and confuse any authorization logic on the resource server relying on the "sub" value."

## What non-compliance looks like

An authorization server puts the `client_id` in `sub` for every grant and the user in a private claim. A resource server that follows the profile returns the same record to every user of the application.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAccessTokenSubjectIsTheClientOrTheResourceOwner` obtains a token through the authorization code grant for the user `alice` and the client `public-app`, and checks that `sub` is `alice` and `client_id` is `public-app`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200.

The captured passing exchange, `sub-is-the-resource-owner`, sends `demo-app`'s authorization request, signs in as a demo user and redeems the code. The token's `client_id` is `demo-app` and its `sub` is the subject identifier of the user who signed in. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
