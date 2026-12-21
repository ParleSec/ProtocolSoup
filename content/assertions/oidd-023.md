---
id: oidd-023
name: issuer is identical to the URL the configuration was retrieved from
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
    sections: ["4.3"]
assertion_text: >-
  The issuer value returned MUST be identical to the Issuer URL that was
  used as the prefix to /.well-known/openid-configuration to retrieve the
  configuration information.
summary: The issuer in the configuration is exactly the Issuer URL the Relying Party used to fetch it.
aliases:
  - issuer validation
  - issuer mismatch
  - provider configuration validation
---
## What this requires

Section 4.3: "The issuer value returned MUST be identical to the Issuer URL that was used as the prefix to /.well-known/openid-configuration to retrieve the configuration information."

The Relying Party builds the configuration URL from an Issuer. The document it gets back has to name that same Issuer, character for character.

## Why it exists

Section 7.2 describes the attack the comparison stops: "An attacker may also attempt to impersonate an OpenID Provider by publishing a Discovery document that contains an issuer Claim using the Issuer URL of the OP being impersonated, but with its own endpoints and signing keys." A document is only an authority on the Issuer whose location it was fetched from.

## What non-compliance looks like

An OpenID Provider reachable under two host names serves one document with one `issuer` at both. Relying Parties configured with the second name fail validation, or skip it and accept a document that could have come from anywhere.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. `issuer` is the base URL, and the document is served at that URL's well-known path only, so the two always agree. `TestProviderConfigurationIsPublishedOnlyAtTheIssuersLocation` requests the configuration at `/.well-known/openid-configuration` of the Issuer and gets it, gets 404 at the same path under `/oidc` and with `/oidc` appended, and gets 405 for a POST. `TestDiscoveryMetadataIsAccurate` checks the configuration against what the OpenID Provider does: the endpoints start with the Issuer, `id_token_signing_alg_values_supported` has `RS256` and not `ES256`, `grant_types_supported` has the grants the Token Endpoint takes and not `client_credentials`, and the scopes and Claims the demo users return are listed.

The captured passing exchange is `configuration-issuer-is-the-request-prefix`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's issuer is identical to the URL that /.well-known/openid-configuration was appended to. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
