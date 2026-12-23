---
id: oidd-011
name: id_token_signing_alg_values_supported includes RS256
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
  - key-management
related_concepts:
  - id-token
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  id_token_signing_alg_values_supported REQUIRED. JSON array containing a
  list of the JWS signing algorithms (alg values) supported by the OP for
  the ID Token to encode the Claims in a JWT [JWT]. The algorithm RS256
  MUST be included.
summary: The configuration lists the algorithms the OpenID Provider signs ID Tokens with, and RS256 is among them.
aliases:
  - id_token_signing_alg_values_supported
  - RS256
  - ID Token signing algorithms
---
## What this requires

Section 3: "id_token_signing_alg_values_supported REQUIRED. JSON array containing a list of the JWS signing algorithms (alg values) supported by the OP for the ID Token to encode the Claims in a JWT [JWT]. The algorithm RS256 MUST be included."

A Relying Party uses the list to know which `alg` values to accept in ID Tokens from this Issuer.

## Why it exists

RS256 is the algorithm every OpenID Provider implements, so its presence tells a Relying Party there is one it can always fall back on. A list also lets a Relying Party refuse an ID Token whose `alg` the Issuer never said it would use.

## What non-compliance looks like

An OpenID Provider lists algorithms it has keys for and never signs with. A Client registers for one of them and receives tokens in another.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `id_token_signing_alg_values_supported` is `RS256` alone, the one algorithm this provider signs ID Tokens with. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names. `TestDiscoveryMetadataIsAccurate` checks the configuration against what the OpenID Provider does: the endpoints start with the Issuer, `id_token_signing_alg_values_supported` has `RS256` and not `ES256`, `grant_types_supported` has the grants the Token Endpoint takes and not `client_credentials`, and the scopes and Claims the demo users return are listed.

The captured passing exchange is `configuration-id-token-signing-alg-values-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's id_token_signing_alg_values_supported includes RS256. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
