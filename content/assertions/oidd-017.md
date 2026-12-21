---
id: oidd-017
name: Configuration is at /.well-known/openid-configuration of the Issuer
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
  OpenID Providers supporting Discovery MUST make a JSON document
  available at the path formed by concatenating the string
  /.well-known/openid-configuration to the Issuer.
summary: The configuration document is at the Issuer followed by /.well-known/openid-configuration, and nowhere else.
aliases:
  - openid-configuration
  - well-known location
  - provider configuration URL
---
## What this requires

Section 4: "OpenID Providers supporting Discovery MUST make a JSON document available at the path formed by concatenating the string /.well-known/openid-configuration to the Issuer."

The path is appended to the Issuer as a string. For an Issuer with no path that is the host's `/.well-known/openid-configuration`. For an Issuer with a path, the well-known part comes after the path.

## Why it exists

A Relying Party is given an Issuer and builds this URL from it. One rule for building it means no per-provider configuration, and it means the document a Relying Party finds is the one the Issuer itself published.

## What non-compliance looks like

An OpenID Provider serves its configuration under an application prefix that is not part of its Issuer. Relying Parties that follow the rule get 404, and the ones hard-coded to the odd path are trusting a document at a location the Issuer does not define.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The Issuer is the origin, so the document is at the root well-known path. The same path under `/oidc` is answered 404. `TestProviderConfigurationIsPublishedOnlyAtTheIssuersLocation` requests the configuration at `/.well-known/openid-configuration` of the Issuer and gets it, gets 404 at the same path under `/oidc` and with `/oidc` appended, and gets 405 for a POST.

The captured passing exchange is `configuration-at-the-issuers-location`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document is there, and its issuer is the Issuer the path was appended to. The captured failing exchange is `configuration-under-the-oidc-prefix`. The conformance client requests /oidc/.well-known/openid-configuration, the location an Issuer ending in /oidc would publish at. This OpenID Provider's Issuer has no path, and it answers 404.
