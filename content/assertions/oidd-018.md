---
id: oidd-018
name: Configuration is returned as application/json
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
    sections: ["4"]
assertion_text: >-
  openid-configuration MUST point to a JSON document compliant with this
  specification and MUST be returned using the application/json content
  type.
summary: The configuration document is JSON and is served as application/json.
aliases:
  - openid-configuration content type
  - application/json
  - provider configuration format
---
## What this requires

Section 4: "openid-configuration MUST point to a JSON document compliant with this specification and MUST be returned using the application/json content type."

The body is a JSON object of metadata values, and the `Content-Type` header says so.

## Why it exists

Relying Party libraries check the media type before they parse. A document served as `text/html`, as a misconfigured static host might, is treated as an error page.

## What non-compliance looks like

An OpenID Provider serves the document from a file store that labels it `application/octet-stream`. Strict clients refuse to read it.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The handler writes the document with `Content-Type: application/json`. `TestProviderConfigurationResponseIsAJSONObjectNamingTheIDTokenIssuer` requests the configuration and gets 200 with `Content-Type: application/json` and a JSON object, whose `issuer` equals the `iss` of an ID Token the OpenID Provider then issues.

The captured passing exchange is `configuration-content-type`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The response's Content-Type is application/json and its body is a JSON document. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
