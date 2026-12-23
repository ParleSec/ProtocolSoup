---
id: oidd-021
name: Configuration response is 200 with a JSON object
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
    sections: ["4.2"]
assertion_text: >-
  A successful response MUST use the 200 OK HTTP status code and return a
  JSON object using the application/json content type that contains a set
  of Claims as its members that are a subset of the Metadata values
  defined in Section 3.
summary: A successful configuration response is 200 with a JSON object whose members are metadata values.
aliases:
  - OpenID Provider Configuration Response
  - 200 OK
  - metadata JSON object
---
## What this requires

Section 4.2: "A successful response MUST use the 200 OK HTTP status code and return a JSON object using the application/json content type that contains a set of Claims as its members that are a subset of the Metadata values defined in Section 3."

The members are a subset of the metadata Section 3 defines. Other specifications register more, and a Relying Party ignores the ones it does not know.

## Why it exists

The response is consumed by software. A fixed status, media type and shape are what let a Relying Party tell a configuration from an error page that happens to be JSON.

## What non-compliance looks like

An OpenID Provider wraps the metadata in an envelope with a `data` member. No Relying Party library finds `issuer` at the top level.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The response is 200, `application/json`, and one JSON object with the metadata as its members. `TestProviderConfigurationResponseIsAJSONObjectNamingTheIDTokenIssuer` requests the configuration and gets 200 with `Content-Type: application/json` and a JSON object, whose `issuer` equals the `iss` of an ID Token the OpenID Provider then issues.

The captured passing exchange is `configuration-response`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The response is 200 OK with the Content-Type application/json, and its body is one JSON object whose members are metadata values. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
