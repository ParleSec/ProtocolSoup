---
id: oidd-007
name: scopes_supported lists the scope values, openid among them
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
  scopes_supported RECOMMENDED. JSON array containing a list of the OAuth
  2.0 [RFC6749] scope values that this server supports. The server MUST
  support the openid scope value.
summary: The configuration lists the scope values the OpenID Provider supports in scopes_supported, and openid is always among them.
aliases:
  - scopes_supported
  - openid scope
  - provider metadata
---
## What this requires

Section 3: "scopes_supported RECOMMENDED. JSON array containing a list of the OAuth 2.0 [RFC6749] scope values that this server supports. The server MUST support the openid scope value."

The list tells a Relying Party what it may ask for. The second sentence is a requirement on the server whatever the list says: it supports `openid`.

## Why it exists

A Relying Party that knows the supported scopes asks for the ones that exist here and plans around the ones that do not. `openid` is the value that makes a request an OpenID Connect request, so a provider without it is not one.

## What non-compliance looks like

An OpenID Provider lists `profile` and `email` and leaves `openid` out. A cautious Relying Party library concludes the server does not speak OpenID Connect.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `scopes_supported` lists `openid`, `profile`, `email`, `address`, `phone`, `roles` and `offline_access`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-scopes-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document lists the scope values the OpenID Provider supports in scopes_supported, openid among them. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
