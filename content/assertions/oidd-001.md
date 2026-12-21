---
id: oidd-001
name: issuer metadata value is an https URL without query or fragment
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
  issuer REQUIRED. URL using the https scheme with no query or fragment
  components that the OP asserts as its Issuer Identifier.
summary: The issuer value in the configuration is the OpenID Provider's Issuer Identifier, an https URL with no query or fragment.
aliases:
  - issuer metadata
  - Issuer Identifier
  - openid-configuration issuer
---
## What this requires

Section 3: "issuer REQUIRED. URL using the https scheme with no query or fragment components that the OP asserts as its Issuer Identifier."

`issuer` is the one value in the document a Relying Party already knows before it fetches it. Everything else in the document is taken on the strength of that value matching.

## Why it exists

The Issuer Identifier is the prefix of the configuration URL and the `iss` of every ID Token. A query or fragment could not survive being used as a URL prefix, and the https scheme is what ties the name to a server that can prove it.

## What non-compliance looks like

An OpenID Provider publishes `issuer` with a trailing slash that its ID Tokens do not have. Relying Parties that compare the two exactly reject every sign-in.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `issuer` is the base URL. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-issuer`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document's issuer is the Issuer the request URL was built from: a URL with no query or fragment component. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
