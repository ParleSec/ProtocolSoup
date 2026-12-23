---
id: oidd-006
name: registration_endpoint is published where registration is offered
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
  registration_endpoint RECOMMENDED. URL of the OP's Dynamic Client
  Registration Endpoint [OpenID.Registration], which MUST use the https
  scheme.
summary: An OpenID Provider that offers Dynamic Client Registration publishes the endpoint's URL in registration_endpoint, an https URL.
aliases:
  - registration_endpoint
  - Dynamic Client Registration
  - provider metadata
---
## What this requires

Section 3: "registration_endpoint RECOMMENDED. URL of the OP's Dynamic Client Registration Endpoint [OpenID.Registration], which MUST use the https scheme."

A Relying Party that finds the member can register itself. One that does not find it knows it needs to be registered some other way.

## Why it exists

Discovery and registration together let a Relying Party start using an OpenID Provider it has never seen. The member is the link between the two, and the https scheme protects the client secret the endpoint hands back.

## What non-compliance looks like

An OpenID Provider supports registration at a path it documents only on its website. Relying Parties that configure themselves from discovery conclude registration is not offered.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `registration_endpoint` is the base URL followed by `/oidc/register`. It is published by a deployment that has Dynamic Client Registration enabled and absent from one that has not. `TestDiscoveryAdvertisesRegistrationWhenEnabled` turns Dynamic Client Registration on and finds `registration_endpoint` in the configuration, with `request_uri_parameter_supported` true.

The captured passing exchange is `configuration-registration-endpoint`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries registration_endpoint, a URL at the Issuer's own origin with the Issuer's scheme. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
