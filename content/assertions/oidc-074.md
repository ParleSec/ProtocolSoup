---
id: oidc-074
name: Several redirect_uri hosts need a sector_identifier_uri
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
  If there are multiple hostnames in the registered redirect_uris, the
  Client MUST register a sector_identifier_uri.
summary: A Client that wants pairwise Subject Identifiers and registers redirect_uris on more than one host has to register a sector_identifier_uri.
aliases:
  - sector_identifier_uri
  - pairwise registration
  - multiple redirect_uri hosts
---
## What this requires

Section 8.1: "If there are multiple hostnames in the registered redirect_uris, the Client MUST register a sector_identifier_uri."

The sentence is addressed to the Client. What ProtocolSoup shows is the other side: its Dynamic Client Registration Endpoint refuses a registration that breaks it.

## Why it exists

With one host, the host is the sector. With several, the OpenID Provider cannot know which one the pairwise `sub` should be bound to, and would either guess or give the same person different identifiers depending on which Redirection URI a request used.

## What non-compliance looks like

A registration endpoint accepts pairwise Clients with Redirection URIs on two hosts and uses the host of each request. The Client sees the same End-User as two different people.

## How ProtocolSoup tests it

Registrations are validated in `registration_validate.go`. A request for `subject_type` `pairwise` with `redirect_uris` on more than one host and no `sector_identifier_uri` is answered 400 `invalid_client_metadata`. `TestPairwiseRegistrationRequiresSectorDocumentForMultipleHosts` validates a registration with `subject_type` `pairwise` and `redirect_uris` on two hosts: without `sector_identifier_uri` it is refused, with an https one it passes.

The captured failing exchange is `pairwise-hosts-without-sector-identifier`. The conformance client sends a Client Registration Request with subject_type pairwise and two redirect_uris on different hosts, and no sector_identifier_uri. The Registration Endpoint answers 400 invalid_client_metadata and registers nothing. There is no passing exchange. The exchange needs a Client registered for it at the Dynamic Client Registration Endpoint. A successful registration returns a client_secret and a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
