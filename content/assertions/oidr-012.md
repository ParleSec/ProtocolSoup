---
id: oidr-012
name: A Client's JWK Set holds no private or symmetric key values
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  The JWK Set MUST NOT contain private or symmetric key values.
summary: A JWK Set a Client registers by value or publishes at its jwks_uri holds public keys only. One with a private member or a symmetric key is refused.
aliases:
  - jwks
  - jwks_uri
  - private key in JWK Set
---
## What this requires

Section 2: "The JWK Set MUST NOT contain private or symmetric key values."

The sentence appears under both `jwks_uri` and `jwks`. A JWK is private when it carries `d`, or for RSA any of `p`, `q`, `dp`, `dq`, `qi` and `oth`. A JWK with `k` is a symmetric key.

This OpenID Provider refuses a `jwks` value with any such member at registration, and refuses a JWK Set fetched from a `jwks_uri` with any such member when it comes to use it.

## Why it exists

A JWK Set is published so that others can verify the Client's signatures. A private key in it lets every reader sign as the Client. A server that stored such a set would also be holding key material it has no business holding.

## What non-compliance looks like

A Client pastes the output of a key generator into `jwks`, private members included, and the server registers it and returns it in the Client Registration Response.

## How ProtocolSoup tests it

`validatePublicJWKS` in `registration_validate.go` returns `invalid_client_metadata` for a key with `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k`. `TestRegisteredJWKSetWithPrivateOrSymmetricKeyValuesIsRefused` generates an RSA key and registers its public JWK with each of the seven private members added in turn, an `oct` key, and a private key beside a public one. All nine are answered 400 and nothing is registered, and the public JWK alone registers. For a set fetched from `jwks_uri`, `TestRemoteClientJWKSRejectsEveryPrivateMember` gives the JWK Set resolver a set whose key carries each of the eight members in turn, even with a `null` value, and checks that the fetch fails with an error that names private key material.

The captured passing exchange is `jwk-set-with-a-public-key`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with a jwks that holds one RSA public key, generated for this exchange. The Client Registration Endpoint answers 201 Created and returns the jwks. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `jwk-set-with-a-private-key`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with a jwks whose RSA key carries the private exponent d. The key is generated for this exchange and used nowhere else. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
