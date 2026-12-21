---
id: atjwt-011
name: client_id claim present in a JWT access token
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.2"]
assertion_text: >-
  client_id REQUIRED - as defined in Section 4.3 of [RFC8693].
summary: A JWT access token carries client_id, the identifier of the client it was issued to.
aliases:
  - client_id claim access token
  - access token client
---
## What this requires

Section 2.2 lists the claims of a JWT access token. Seven are REQUIRED: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. The entry for the client reads: "client_id REQUIRED - as defined in Section 4.3 of [RFC8693]."

RFC 8693 defines the claim as the identifier of the OAuth client that requested the token. It is the `client_id` the client is registered under at the authorization server, not a display name.

## Why it exists

The subject says whose access this is. The client says which application is using it. A resource server often needs both: to apply a per-application rate limit, to log which integration made a change, or to refuse an application it has stopped trusting while the user's other applications keep working. In the client credentials grant `sub` and `client_id` may be the same value, and the claim is still required so that a resource server reads it from one place.

## What non-compliance looks like

An authorization server writes the client into a private claim such as `azp` or `cid` and omits `client_id`. A resource server written against the profile finds no client and treats every token as coming from an unknown application.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAuthorizationCodeAccessTokenFollowsRFC9068` redeems an authorization code as `public-app` and checks the access token: `typ` is `at+jwt`, `iss` is the authorization server's issuer, `aud` is the protected resource, `client_id` is `public-app`, `sub` is the user `alice`, and `exp`, `iat` and `jti` are present. It then presents the token at `/oauth2/resource` and gets 200. `TestClientCredentialsTokenNamesTheResourceAndTheClient` checks the claim on a client credentials token and checks that the introspection response reports the same client.

The captured passing exchange is `client-id-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `client_id` claim is `machine-client`. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
