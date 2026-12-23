---
id: oidr-014
name: sector_identifier_uri is used to calculate pairwise sub values
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  Providers that use pairwise sub (subject) values SHOULD utilize the
  sector_identifier_uri value provided in the Subject Identifier calculation
  for pairwise identifiers.
summary: For a Client that registered a sector_identifier_uri, the pairwise sub is calculated from the host of that URL, not from its Redirection URIs.
aliases:
  - sector_identifier_uri
  - pairwise sub
  - Sector Identifier
---
## What this requires

Section 2: "Providers that use pairwise sub (subject) values SHOULD utilize the sector_identifier_uri value provided in the Subject Identifier calculation for pairwise identifiers."

A pairwise `sub` is different for each sector, so that two Relying Parties cannot match up the same End-User. Without a `sector_identifier_uri` the sector is the host of the Client's Redirection URIs. With one, this OpenID Provider uses the host of the `sector_identifier_uri` in the calculation.

## Why it exists

One organisation often runs several sites, and may move a site to a new domain. The `sector_identifier_uri` lets those Clients share one sector, so the End-User keeps the same `sub` across them and across the move.

## What non-compliance looks like

A server validates the `sector_identifier_uri` at registration and then calculates the `sub` from the Redirection URI host anyway. Two Clients that registered the same sector see the same person as two.

## How ProtocolSoup tests it

`sectorIdentifier` in the Mock IdP's `provider.go` returns the host of the registered `sector_identifier_uri` when there is one. `TestPairwiseSubjectIsCalculatedFromTheRegisteredSectorIdentifierURI` gives two Clients on different hosts the same `sector_identifier_uri` and gets the same `sub` for the same End-User. The Client without it gets another `sub`, a Client whose Redirection URI is on the sector's own host gets the shared one, and another sector gets another.

There is no captured exchange. A sector identifier file is fetched from the https URL the Client names when it registers. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
