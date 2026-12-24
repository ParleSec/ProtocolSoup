---
id: oidr-042
name: sector_identifier_uri is an https URL of a JSON array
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
  The value of the sector_identifier_uri MUST be a URL using the https scheme
  that references a JSON file containing an array of redirect_uri values.
summary: A sector_identifier_uri is an https URL, and the file there is a JSON array of redirect_uri strings. Anything else fails the registration.
aliases:
  - sector_identifier_uri
  - sector identifier document
  - pairwise registration
---
## What this requires

Section 5: "The value of the sector_identifier_uri MUST be a URL using the https scheme that references a JSON file containing an array of redirect_uri values."

Two things are fixed: the scheme of the URL, and the shape of what it serves. The file is a single JSON array whose elements are Redirection URI strings.

This OpenID Provider accepts the member only from a Client that asks for `subject_type` `pairwise`, and fetches the file through its guarded outbound client, which opens connections to public addresses only.

## Why it exists

The file is the proof that the sites named in it belong together. Over plain http it could be altered on the way, and an attacker could add a Redirection URI to someone else's sector.

## What non-compliance looks like

A server accepts `http://client.example.org/sector.json`, or accepts a JSON object with a `redirect_uris` member where the array should be.

## How ProtocolSoup tests it

`validatePairwiseSectorRequest` in `registration_validate.go` holds the URL to `https`, and `sectorDocumentListsRedirectURIs` decodes the fetched file as an array of strings. `TestSectorIdentifierURIMustBeAnHTTPSURLOfAJSONArray` posts six pairwise registrations whose `sector_identifier_uri` is `http`, has no scheme, is a `file` or `data` URL, or carries a fragment. Each is answered 400 `invalid_client_metadata`. It then gives the document check eight bodies that are not an array of strings, among them an object, a string, an array of objects and two arrays in a row, and each is refused.

The captured failing exchange is `sector-identifier-uri-with-http`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with subject_type pairwise and the sector_identifier_uri http://client.example.org/sector.json. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing. There is no passing exchange. A sector identifier file is fetched from the https URL the Client names when it registers. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
