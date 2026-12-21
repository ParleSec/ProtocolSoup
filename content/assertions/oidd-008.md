---
id: oidd-008
name: response_types_supported lists code, id_token and id_token token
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
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  response_types_supported REQUIRED. JSON array containing a list of the
  OAuth 2.0 response_type values that this OP supports. Dynamic OpenID
  Providers MUST support the code, id_token, and the id_token token
  Response Type values.
summary: The configuration lists the response_type values the OpenID Provider supports. A Dynamic OpenID Provider supports code, id_token and id_token token.
aliases:
  - response_types_supported
  - response types
  - Dynamic OpenID Provider
---
## What this requires

Section 3: "response_types_supported REQUIRED. JSON array containing a list of the OAuth 2.0 response_type values that this OP supports. Dynamic OpenID Providers MUST support the code, id_token, and the id_token token Response Type values."

A Dynamic OpenID Provider is one that Relying Parties can discover and register with on their own. The three values cover the Authorization Code Flow and both forms of the Implicit Flow.

## Why it exists

A Relying Party that arrives by discovery was not written for this provider. It can only be sure of working if a known set of response types is always there, and the list tells it what else it may use.

## What non-compliance looks like

An OpenID Provider with open registration supports `code` only. A single-page application that registers itself and uses `id_token` is refused at its first request.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `response_types_supported` lists `code`, `token`, `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names. `TestDiscoveryMetadataIsAccurate` checks the configuration against what the OpenID Provider does: the endpoints start with the Issuer, `id_token_signing_alg_values_supported` has `RS256` and not `ES256`, `grant_types_supported` has the grants the Token Endpoint takes and not `client_credentials`, and the scopes and Claims the demo users return are listed.

The captured passing exchange is `configuration-response-types-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's response_types_supported includes code, id_token and id_token token. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
