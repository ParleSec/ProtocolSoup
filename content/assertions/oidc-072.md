---
id: oidc-072
name: Discovery document lists the Subject Identifier types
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
  - authentication
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["8"]
assertion_text: >-
  The OpenID Provider's Discovery document MUST list its supported Subject
  Identifier types in the subject_types_supported element.
summary: The OpenID Provider's configuration lists the Subject Identifier types it supports in subject_types_supported.
aliases:
  - subject_types_supported
  - Subject Identifier types
  - public and pairwise
---
## What this requires

Section 8: "The OpenID Provider's Discovery document MUST list its supported Subject Identifier types in the subject_types_supported element."

The two types are `public`, the same `sub` for every Client, and `pairwise`, a different `sub` for each Client or group of Clients.

## Why it exists

A Client that registers dynamically chooses a `subject_type`, and it can only choose well if it knows what is on offer. A Client that needs to correlate users across its own applications also needs to know which type it will get.

## What non-compliance looks like

An OpenID Provider issues pairwise identifiers and does not say so. Two applications of one company, expecting a shared `sub`, cannot match their users.

## How ProtocolSoup tests it

The configuration is built in `discovery.go` and lists `public` and `pairwise`, the two types a Client may register for at this OpenID Provider. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `subject-types-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document lists the Subject Identifier types the OpenID Provider supports in subject_types_supported. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
