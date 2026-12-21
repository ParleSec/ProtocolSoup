---
id: atjwt-024
name: Metadata and OpenID Connect discovery agree
protocols:
  - oauth2
  - oidc
use_cases:
  - discovery
actors:
  - authorization-server
  - identity-provider
  - resource-server
patterns:
  - metadata-discovery
problem_domains:
  - discovery
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  If an authorization server supports both OAuth 2.0 Authorization Server
  Metadata and OpenID Connect discovery, the values provided MUST be
  consistent across the two publication methods.
summary: A server that publishes both RFC 8414 metadata and an OpenID Connect discovery document gives the same values in each.
aliases:
  - openid-configuration and oauth-authorization-server
  - metadata consistency
  - two discovery documents
---
## What this requires

Section 4: "If an authorization server supports both OAuth 2.0 Authorization Server Metadata and OpenID Connect discovery, the values provided MUST be consistent across the two publication methods."

An OpenID Provider is also an OAuth authorization server, and many publish two documents: `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`. Where both carry a member, such as `issuer`, `jwks_uri` or `token_endpoint`, the values have to agree.

## Why it exists

A resource server may read either document. If one names a different `jwks_uri` or `issuer` from the other, two resource servers validating the same token reach different answers, and which one is right depends on which document each happened to fetch. The same goes for clients choosing endpoints. One server has one configuration, and both documents are views of it.

## What non-compliance looks like

A server generates its OpenID Connect document from live configuration and serves a hand-written RFC 8414 document. After a key store migration the first points at the new `jwks_uri` and the second at the old one. APIs that read the second reject tokens signed with the new keys.

## How ProtocolSoup tests it

The OpenID Provider at the origin publishes both documents, built from the same values in `backend/internal/protocols/oidc/authorization_server.go` and `discovery.go`. `TestTheTwoMetadataDocumentsAgree` fetches both and compares every member that appears in both, failing on any difference, and fails if fewer than fifteen members are shared. `TestOriginIssuerPublishesBothMetadataDocuments` checks `issuer` and `token_endpoint` through the full router.

The captured passing exchange, `both-publication-methods-agree`, fetches both documents from the deployed app and compares `issuer`, `jwks_uri` and every other member the two share. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
