---
id: oidc-089
name: RS256 ID Token signing is supported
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
  - key-management
  - authentication
related_concepts:
  - jwks
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["15.1"]
assertion_text: >-
  OPs MUST support signing ID Tokens with the RSA SHA-256 algorithm (an
  alg value of RS256), unless the OP only supports returning ID Tokens
  from the Token Endpoint (as is the case for the Authorization Code Flow)
  and only allows Clients to register specifying none as the requested ID
  Token signing algorithm.
summary: An OpenID Provider can sign ID Tokens with RS256.
aliases:
  - RS256
  - RSA SHA-256
  - ID Token signing algorithm
---
## What this requires

Section 15.1: "OPs MUST support signing ID Tokens with the RSA SHA-256 algorithm (an alg value of RS256), unless the OP only supports returning ID Tokens from the Token Endpoint (as is the case for the Authorization Code Flow) and only allows Clients to register specifying none as the requested ID Token signing algorithm."

RS256 is RSASSA-PKCS1-v1_5 with SHA-256. An OpenID Provider may offer other algorithms as well. This is the one every Relying Party can count on, and the default when a Client registers no preference.

## Why it exists

Interoperability needs one algorithm both sides are sure to share. A Relying Party library that implements RS256 can verify an ID Token from any conformant OpenID Provider without negotiation.

## What non-compliance looks like

An OpenID Provider signs only with ES256. A Relying Party whose platform library implements the mandatory algorithm alone cannot verify its tokens.

## How ProtocolSoup tests it

ID Tokens are signed in `internal/crypto/jwt.go` with the provider's RSA key, and the configuration lists `RS256` in `id_token_signing_alg_values_supported`. `TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes` rotates the signing key so the JWK Set holds more than one, issues an ID Token, and checks its JOSE Header and signature: `alg` is `RS256`, there is no `x5u`, `x5c`, `jku` or `jwk`, a `kid` is present, and the signature verifies with the key of that `kid` in the JWK Set the OpenID Provider serves. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `id-token-signed-with-rs256`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. It then fetches the JWK Set at the jwks_uri. The ID Token is a JWS with the alg RS256, and its signature verifies with the published key its kid names. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
