---
id: oidd-009
name: Dynamic OpenID Provider supports authorization_code and implicit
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  Dynamic OpenID Providers MUST support the authorization_code and
  implicit Grant Type values and MAY support other Grant Types.
summary: A Dynamic OpenID Provider supports the authorization_code and implicit grant types.
aliases:
  - grant_types_supported
  - authorization_code and implicit
  - Dynamic OpenID Provider
---
## What this requires

Section 3: "Dynamic OpenID Providers MUST support the authorization_code and implicit Grant Type values and MAY support other Grant Types."

`grant_types_supported` is the list. When the member is omitted its default is exactly these two values.

## Why it exists

Grant types and response types are two views of the same flows. A Client registers the grant types it will use, and a provider that accepts self-registered Clients has to accept the two that every OpenID Connect Client may need.

## What non-compliance looks like

An OpenID Provider publishes `grant_types_supported` with `authorization_code` alone while accepting `id_token` requests. Clients that register `implicit`, as the flow requires, are rejected at registration.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `grant_types_supported` lists `authorization_code`, `implicit` and `refresh_token`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names. `TestDiscoveryMetadataIsAccurate` checks the configuration against what the OpenID Provider does: the endpoints start with the Issuer, `id_token_signing_alg_values_supported` has `RS256` and not `ES256`, `grant_types_supported` has the grants the Token Endpoint takes and not `client_credentials`, and the scopes and Claims the demo users return are listed.

The captured passing exchange is `configuration-grant-types-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's grant_types_supported includes authorization_code and implicit. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
