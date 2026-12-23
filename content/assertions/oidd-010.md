---
id: oidd-010
name: subject_types_supported lists public or pairwise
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
  subject_types_supported REQUIRED. JSON array containing a list of the
  Subject Identifier types that this OP supports. Valid types include
  pairwise and public.
summary: The configuration lists the Subject Identifier types the OpenID Provider supports in subject_types_supported.
aliases:
  - subject_types_supported
  - public and pairwise
  - provider metadata
---
## What this requires

Section 3: "subject_types_supported REQUIRED. JSON array containing a list of the Subject Identifier types that this OP supports. Valid types include pairwise and public."

`public` gives every Client the same `sub` for an End-User. `pairwise` gives each sector its own.

## Why it exists

The type decides whether two Clients can recognise the same person. A Relying Party choosing a `subject_type` at registration, or planning to share accounts across its applications, needs to know which types exist here.

## What non-compliance looks like

An OpenID Provider omits the member. A Relying Party library that treats the REQUIRED metadata as a validity check refuses to use the provider.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The document is built in `discovery.go` from the deployment's base URL and the features it has enabled. `subject_types_supported` lists `public` and `pairwise`. `TestProviderConfigurationCarriesTheMetadataSection3Defines` reads the configuration and checks each member Section 3 defines: the REQUIRED and RECOMMENDED ones are present, each endpoint is a URL under the Issuer, and each list holds the values the specification names.

The captured passing exchange is `configuration-subject-types-supported`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The document carries subject_types_supported, and public is in it. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
