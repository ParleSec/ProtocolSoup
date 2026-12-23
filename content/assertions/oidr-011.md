---
id: oidr-011
name: jwks_uri uses the https scheme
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
  - federation
  - key-management
related_concepts:
  - jwks
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  jwks_uri OPTIONAL. URL for the Client's JWK Set [JWK] document, which MUST
  use the https scheme.
summary: A Client's jwks_uri has to be an https URL. This OpenID Provider refuses a registration whose jwks_uri is anything else.
aliases:
  - jwks_uri
  - client JWK Set
  - invalid_client_metadata
---
## What this requires

Section 2: "jwks_uri OPTIONAL. URL for the Client's JWK Set [JWK] document, which MUST use the https scheme."

The OpenID Provider fetches the Client's keys from this URL to check the signatures on its client assertions and Request Objects. The URL has to use `https`, with no fragment.

## Why it exists

The keys at `jwks_uri` are what the Client is authenticated with. Fetched over plain http, they can be replaced on the way by anyone on the path, who can then sign as the Client.

## What non-compliance looks like

A server registers `jwks_uri` `http://client.example.org/jwks.json` and later verifies a `private_key_jwt` assertion with whatever that URL returns.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` passes `jwks_uri` to `validateHTTPSURL`. `TestRegisteredJWKSURIMustUseHTTPS` posts five registrations for `private_key_jwt`: with an `http` URL, an `http` loopback URL, a value with no scheme, a `file` URL and an `https` URL with a fragment. Each is answered 400 `invalid_client_metadata` and nothing is registered. The `https` URL registers and comes back in the response.

The captured passing exchange is `jwks-uri-with-https`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with the jwks_uri https://client.example.org/jwks.json. The Client Registration Endpoint answers 201 Created and returns the jwks_uri. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `jwks-uri-with-http`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with the jwks_uri http://client.example.org/jwks.json. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
