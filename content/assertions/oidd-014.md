---
id: oidd-014
name: claims_supported lists the Claim Names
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
normative_level: RECOMMENDED
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  claims_supported RECOMMENDED. JSON array containing a list of the Claim
  Names of the Claims that the OpenID Provider MAY be able to supply
  values for.
summary: The configuration lists the names of the Claims the OpenID Provider may be able to supply in claims_supported.
aliases:
  - claims_supported
  - Claim Names
  - provider metadata
---
## What this requires

Section 3: "claims_supported RECOMMENDED. JSON array containing a list of the Claim Names of the Claims that the OpenID Provider MAY be able to supply values for."

The list is of names the provider knows how to return. It is not a promise that any particular End-User has a value for each.

## Why it exists

A Relying Party decides what to request, and what to ask the user for itself, from this list. Without it the only way to learn what a provider can supply is to sign in and see what comes back.

## What non-compliance looks like

An OpenID Provider lists Claims it never populates. A Relying Party skips its own address form because `address` is advertised and ends up with no address.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `claims_supported` lists the ID Token Claims, the Claims of the `profile`, `email`, `address` and `phone` scopes, and `roles`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names. `TestDiscoveryMetadataIsAccurate` checks the configuration against what the OpenID Provider does: the endpoints start with the Issuer, `id_token_signing_alg_values_supported` has `RS256` and not `ES256`, `grant_types_supported` has the grants the Token Endpoint takes and not `client_credentials`, and the scopes and Claims the demo users return are listed.

The captured passing exchange is `configuration-claims-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document lists the Claim Names the OpenID Provider can supply in claims_supported, sub among them. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
