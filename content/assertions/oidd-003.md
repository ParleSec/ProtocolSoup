---
id: oidd-003
name: token_endpoint is published unless only the Implicit Flow is used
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
  token_endpoint URL of the OP's OAuth 2.0 Token Endpoint [OpenID.Core].
  This is REQUIRED unless only the Implicit Flow is used. This URL MUST
  use the https scheme and MAY contain port, path, and query parameter
  components.
summary: The configuration gives the URL of the Token Endpoint in token_endpoint, an https URL, unless the provider only does the Implicit Flow.
aliases:
  - token_endpoint
  - Token Endpoint URL
  - provider metadata
---
## What this requires

Section 3: "token_endpoint URL of the OP's OAuth 2.0 Token Endpoint [OpenID.Core]. This is REQUIRED unless only the Implicit Flow is used. This URL MUST use the https scheme and MAY contain port, path, and query parameter components."

A provider that issues Authorization Codes has a Token Endpoint to redeem them at, and says where it is.

## Why it exists

A Relying Party takes this URL from the document and uses it without further checks. Over https, the server that answers has proved it holds a certificate for the name. Over http, anyone on the network path can answer in its place. This endpoint receives Authorization Codes and client secrets and returns tokens, the most sensitive exchange in the protocol.

## What non-compliance looks like

An OpenID Provider lists the `code` response type and omits `token_endpoint`. A Relying Party completes the redirect and has nowhere to redeem the code.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `token_endpoint` is the base URL followed by `/oidc/token`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-token-endpoint`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries token_endpoint, a URL at the Issuer's own origin with the Issuer's scheme. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
