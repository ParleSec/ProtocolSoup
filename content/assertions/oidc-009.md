---
id: oidc-009
name: ID Token alg is not none
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
problem_domains:
  - authentication
related_concepts:
  - id-token
  - jwt
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  ID Tokens MUST NOT use none as the alg value unless the Response Type
  used returns no ID Token from the Authorization Endpoint (such as when
  using the Authorization Code Flow) and the Client explicitly requested
  the use of none at Registration time.
summary: An ID Token is never an Unsecured JWT with alg none, except in one narrow case the Client must have registered for.
aliases:
  - alg none
  - Unsecured JWT
  - unsigned ID Token
---
## What this requires

Section 2: "ID Tokens MUST NOT use none as the alg value unless the Response Type used returns no ID Token from the Authorization Endpoint (such as when using the Authorization Code Flow) and the Client explicitly requested the use of none at Registration time."

The exception needs both halves: the response type returns no ID Token from the Authorization Endpoint, and the Client asked for `none` when it registered. An OpenID Provider is free never to offer it.

## Why it exists

An ID Token that arrives through the browser has no protection but its signature. The exception exists because a token fetched straight from the Token Endpoint over TLS is already authenticated by the connection, so a Client may choose to skip the signature there. No Client can be given an unsigned token it did not ask for.

## What non-compliance looks like

An OpenID Provider issues `alg` `none` ID Tokens to any Client that puts `none` in a request parameter, or returns one in a fragment. A Relying Party library that accepts `none` then accepts tokens anyone could have written.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. This OpenID Provider signs every ID Token with RS256 and does not let a Client register `none` as its ID Token signing algorithm, so the exception never applies. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `id-token-alg-is-not-none`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. It then fetches the JWK Set at the jwks_uri. The ID Token is a JWS with the alg RS256, and its signature verifies with the published key its kid names. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
