---
id: atjwt-023
name: Signing keys and issuer advertised through metadata
protocols:
  - oauth2
use_cases:
  - delegated-api-access
  - discovery
actors:
  - authorization-server
  - resource-server
patterns:
  - bearer
  - audience-restricted
  - metadata-discovery
problem_domains:
  - authorization
  - discovery
  - key-management
related_concepts:
  - access-token
  - jwt
  - jwks
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  Authorization servers SHOULD use OAuth 2.0 Authorization Server Metadata
  [RFC8414] to advertise to resource servers their signing keys via
  "jwks_uri" and what "iss" claim value to expect via the "issuer"
  metadata value.
summary: An authorization server publishes its signing keys and its issuer value in RFC 8414 metadata, where resource servers find them.
aliases:
  - jwks_uri resource server
  - access token validation keys
  - issuer metadata for resource servers
---
## What this requires

Section 4: "Authorization servers SHOULD use OAuth 2.0 Authorization Server Metadata [RFC8414] to advertise to resource servers their signing keys via "jwks_uri" and what "iss" claim value to expect via the "issuer" metadata value."

A resource server needs two things to validate a JWT access token: the keys to check the signature and the issuer value to compare `iss` with. The recommendation is that both come from the server's metadata document, so a resource server is configured with one URL.

## Why it exists

Keys change. A resource server with a key pasted into its configuration breaks at the next rotation, or worse, keeps trusting a key that was withdrawn. Publishing through metadata lets resource servers follow rotation by re-fetching `jwks_uri`. Section 4 adds a consequence for how they use the set: "An authorization server can sign JWT access tokens with any of the keys advertised via authorization server (AS) metadata or OpenID Connect discovery."

## What non-compliance looks like

An authorization server documents its public key in a wiki page and publishes no metadata. Each API team copies the key by hand. After a rotation, half the APIs reject every token until someone updates them.

## How ProtocolSoup tests it

The authorization server at `/oauth2` publishes `issuer` and `jwks_uri` in its RFC 8414 document. `TestAccessTokenValidatesWithThePublishedMetadataAlone` acts as a resource server would with nothing but the metadata URL: it reads `issuer` and `jwks_uri` from the document, fetches the JWK Set, requests a token as `machine-client`, and validates the token with only those two values. The token's `iss` equals the metadata `issuer`.

The captured passing exchange, `keys-and-issuer-from-the-metadata`, does the same against the deployed app. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
