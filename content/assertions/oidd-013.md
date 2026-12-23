---
id: oidd-013
name: Token Endpoint JWT authentication supports RS256 and never none
protocols:
  - oidc
use_cases:
  - discovery
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - metadata-discovery
problem_domains:
  - discovery
  - authentication
related_concepts:
  - jwt
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  token_endpoint_auth_signing_alg_values_supported OPTIONAL. JSON array
  containing a list of the JWS signing algorithms (alg values) supported
  by the Token Endpoint for the signature on the JWT [JWT] used to
  authenticate the Client at the Token Endpoint for the private_key_jwt
  and client_secret_jwt authentication methods. Servers SHOULD support
  RS256. The value none MUST NOT be used.
summary: The algorithms listed for JWT client authentication at the Token Endpoint include RS256 and never none.
aliases:
  - token_endpoint_auth_signing_alg_values_supported
  - private_key_jwt algorithms
  - alg none
---
## What this requires

Section 3: "token_endpoint_auth_signing_alg_values_supported OPTIONAL. JSON array containing a list of the JWS signing algorithms (alg values) supported by the Token Endpoint for the signature on the JWT [JWT] used to authenticate the Client at the Token Endpoint for the private_key_jwt and client_secret_jwt authentication methods. Servers SHOULD support RS256. The value none MUST NOT be used."

The list applies to `private_key_jwt` and `client_secret_jwt`, where the Client authenticates with a JWT it signs.

## Why it exists

An unsigned JWT authenticates nobody: anyone can write one with any `client_id` in it. Listing `none` would be an invitation to do exactly that. RS256 is there so that every Client has an algorithm it can count on.

## What non-compliance looks like

An OpenID Provider copies its Request Object algorithm list, `none` included, into this member. A Client library tries the first entry and the server, if it honours its own metadata, accepts unauthenticated Clients.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `token_endpoint_auth_signing_alg_values_supported` lists `RS256`, `ES256` and `EdDSA`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-token-endpoint-auth-signing-alg-values-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's token_endpoint_auth_signing_alg_values_supported includes RS256 and does not include none. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
