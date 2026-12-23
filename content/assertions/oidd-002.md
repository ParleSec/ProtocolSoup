---
id: oidd-002
name: authorization_endpoint is published as an https URL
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
  authorization_endpoint REQUIRED. URL of the OP's OAuth 2.0 Authorization
  Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY
  contain port, path, and query parameter components.
summary: The configuration gives the URL of the Authorization Endpoint in authorization_endpoint, and it is an https URL.
aliases:
  - authorization_endpoint
  - Authorization Endpoint URL
  - provider metadata
---
## What this requires

Section 3: "authorization_endpoint REQUIRED. URL of the OP's OAuth 2.0 Authorization Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY contain port, path, and query parameter components."

This is where the Relying Party sends the End-User's browser to sign in. Every OpenID Provider has one, so the member is always present.

## Why it exists

A Relying Party takes this URL from the document and uses it without further checks. Over https, the server that answers has proved it holds a certificate for the name. Over http, anyone on the network path can answer in its place. For this endpoint the request carries the Client's `state` and `nonce`, and the page behind it collects the End-User's credentials.

## What non-compliance looks like

An OpenID Provider behind a TLS-terminating proxy builds its metadata from the scheme of the internal request and publishes an http URL. Browsers send Authentication Requests in the clear.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `authorization_endpoint` is the base URL followed by `/oidc/authorize`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-authorization-endpoint`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries authorization_endpoint, a URL at the Issuer's own origin with the Issuer's scheme. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
