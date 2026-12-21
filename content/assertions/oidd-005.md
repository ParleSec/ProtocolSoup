---
id: oidd-005
name: jwks_uri is published as an https URL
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
  - jwks
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  jwks_uri REQUIRED. URL of the OP's JWK Set [JWK] document, which MUST
  use the https scheme.
summary: The configuration gives the URL of the OpenID Provider's JWK Set in jwks_uri, and it is an https URL.
aliases:
  - jwks_uri
  - JWK Set URL
  - signing keys
---
## What this requires

Section 3: "jwks_uri REQUIRED. URL of the OP's JWK Set [JWK] document, which MUST use the https scheme."

The JWK Set holds the public keys a Relying Party verifies ID Token signatures with.

## Why it exists

Whoever controls the response at `jwks_uri` controls which keys the Relying Party trusts. A JWK Set fetched over http can be replaced in transit by an attacker's, and then the attacker signs ID Tokens the Relying Party accepts.

## What non-compliance looks like

An OpenID Provider publishes an http `jwks_uri`. An attacker on a shared network answers the key fetch and can then sign in to the Relying Party as anyone.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `jwks_uri` is the base URL followed by `/oidc/.well-known/jwks.json`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-jwks-uri`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries jwks_uri, a URL at the Issuer's own origin with the Issuer's scheme. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
