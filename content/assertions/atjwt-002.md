---
id: atjwt-002
name: JWT access tokens signed with asymmetric cryptography
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - resource-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
  - key-management
related_concepts:
  - access-token
  - jwt
  - jwks
normative_level: RECOMMENDED
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.1"]
assertion_text: >-
  Although JWT access tokens can use any signing algorithm, use of
  asymmetric cryptography is RECOMMENDED as it simplifies the process of
  acquiring validation information for resource servers (see Section 4).
summary: A JWT access token is signed with an asymmetric algorithm, so a resource server needs only public keys to validate it.
aliases:
  - asymmetric access token signature
  - RS256 access token
  - HS256 access token
---
## What this requires

Section 2.1: "Although JWT access tokens can use any signing algorithm, use of asymmetric cryptography is RECOMMENDED as it simplifies the process of acquiring validation information for resource servers (see Section 4)."

Asymmetric means the authorization server signs with a private key and everyone else verifies with the public one: RS256, PS256, ES256 and their relatives. The alternative is an HMAC algorithm such as HS256, where signer and verifier share one secret.

## Why it exists

Section 4 repeats the recommendation and gives the reason: "For the purpose of facilitating validation data retrieval, it is RECOMMENDED here that authorization servers sign JWT access tokens with an asymmetric algorithm."

With a public key, a resource server fetches what it needs from the `jwks_uri` in the server's metadata. With a shared secret, the secret has to be delivered to every resource server out of band, and every resource server that holds it can also mint tokens.

## What non-compliance looks like

An authorization server signs access tokens with HS256 and gives the secret to each API team. One API is compromised, and the attacker can now issue tokens that every other API accepts.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. It signs with the RSA key of the server's key set. `TestAccessTokenIsSignedWithRS256UnderAPublishedKey` checks that `alg` is `RS256`, that `kid` names the published RSA key, and that the token validates under the published JWK Set alone.

The captured passing exchange is `asymmetric-signature`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `alg` header is `RS256` and it carries a signature. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
