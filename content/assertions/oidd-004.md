---
id: oidd-004
name: userinfo_endpoint is published as an https URL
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
  userinfo_endpoint RECOMMENDED. URL of the OP's UserInfo Endpoint
  [OpenID.Core]. This URL MUST use the https scheme and MAY contain port,
  path, and query parameter components.
summary: The configuration gives the URL of the UserInfo Endpoint in userinfo_endpoint, and it is an https URL.
aliases:
  - userinfo_endpoint
  - UserInfo Endpoint URL
  - provider metadata
---
## What this requires

Section 3: "userinfo_endpoint RECOMMENDED. URL of the OP's UserInfo Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY contain port, path, and query parameter components."

RECOMMENDED means a provider that has a UserInfo Endpoint publishes it. A Relying Party has no other standard way to find it.

## Why it exists

A Relying Party takes this URL from the document and uses it without further checks. Over https, the server that answers has proved it holds a certificate for the name. Over http, anyone on the network path can answer in its place. This endpoint is called with an Access Token and returns the End-User's Claims.

## What non-compliance looks like

An OpenID Provider has a UserInfo Endpoint and leaves it out of its metadata. Relying Parties configured by discovery alone never fetch the Claims that are not in the ID Token.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `userinfo_endpoint` is the base URL followed by `/oidc/userinfo`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-userinfo-endpoint`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries userinfo_endpoint, a URL at the Issuer's own origin with the Issuer's scheme. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
