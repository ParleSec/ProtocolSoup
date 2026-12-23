---
id: oidr-043
name: Every registered redirect_uri is in the sector identifier array
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["5"]
assertion_text: >-
  The values registered in redirect_uris MUST be included in the elements of
  the array, or registration MUST fail.
summary: A registration with a sector_identifier_uri fails unless every one of its redirect_uris is an element of the array the URL serves.
aliases:
  - sector_identifier_uri
  - sector identifier document
  - invalid_client_metadata
---
## What this requires

Section 5: "The values registered in redirect_uris MUST be included in the elements of the array, or registration MUST fail."

The array may list more Redirection URIs than this Client registers, since other Clients of the same sector are in it too. It may not list fewer. Each registered value has to be an element, compared as a string.

## Why it exists

The file is published by whoever controls the sector. A Client whose Redirection URI is not in it has no claim to that sector, and would otherwise receive the same pairwise `sub` values as the sites that are.

## What non-compliance looks like

A server fetches the file, finds one of the Client's two Redirection URIs in it, and registers the Client. The other URI now shares a sector it was never admitted to.

## How ProtocolSoup tests it

`sectorDocumentListsRedirectURIs` in `registration_validate.go` returns `invalid_client_metadata` for the first registered value that is not an element. `TestSectorIdentifierDocumentMustListEveryRegisteredRedirectURI` uses the three-element array of the specification's example. One, two or two reordered values from it pass. A value that is not listed, one listed beside one that is not, and a listed value with a trailing slash, another case, a query or port 443 are each refused, and so is any value against an empty array.

There is no captured exchange. A sector identifier file is fetched from the https URL the Client names when it registers. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
