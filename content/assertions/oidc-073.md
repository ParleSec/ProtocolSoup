---
id: oidc-073
name: Pairwise sub is unique for each Sector Identifier
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
problem_domains:
  - authentication
  - federation
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["8.1"]
assertion_text: >-
  When pairwise Subject Identifiers are used, the OpenID Provider MUST
  calculate a unique sub (subject) value for each Sector Identifier.
summary: With pairwise Subject Identifiers, each Sector Identifier gets its own sub for the same End-User.
aliases:
  - pairwise Subject Identifier
  - Sector Identifier
  - PPID
---
## What this requires

Section 8.1: "When pairwise Subject Identifiers are used, the OpenID Provider MUST calculate a unique sub (subject) value for each Sector Identifier."

The Sector Identifier is the host of the Client's `sector_identifier_uri`, or of its `redirect_uris` when there is one host. The `sub` for one sector cannot be turned into the `sub` for another by anyone but the OpenID Provider.

## Why it exists

A shared identifier lets Clients compare notes about a person. Section 17.3: "To protect the End-User from possible correlation among Clients, the use of a Pairwise Pseudonymous Identifier (PPID) as the sub (subject) SHOULD be considered." That only works if the values differ between sectors.

## What non-compliance looks like

An OpenID Provider computes the pairwise `sub` from the End-User alone, or with a guessable function of the Client's name. Two Clients match their user tables as if the identifiers were public.

## How ProtocolSoup tests it

Pairwise subjects are derived in `internal/mockidp/provider.go` from the End-User, the Sector Identifier and a salt only the deployment holds, so the value is stable for one sector and different for another. `TestPairwiseSubjectIsDeterministicAndSectorBound` derives pairwise subjects for one End-User: the same Client gets the same value every time, and a Client on another host gets a different one.

There is no captured exchange. The exchange needs a Client registered for it at the Dynamic Client Registration Endpoint. A successful registration returns a client_secret and a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
