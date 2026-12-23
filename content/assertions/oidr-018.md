---
id: oidr-018
name: Client assertions not signed with the registered alg are rejected
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - signed-assertion
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  All Token Requests using these authentication methods from this Client MUST
  be rejected, if the JWT is not signed with this algorithm.
summary: "A Client that registered token_endpoint_auth_signing_alg is held to it: a private_key_jwt assertion signed with another algorithm is refused, even when the key is the Client's."
aliases:
  - token_endpoint_auth_signing_alg
  - private_key_jwt
  - client_assertion
---
## What this requires

Section 2: "All Token Requests using these authentication methods from this Client MUST be rejected, if the JWT is not signed with this algorithm."

"These authentication methods" are `private_key_jwt` and `client_secret_jwt`, and "this algorithm" is the Client's registered `token_endpoint_auth_signing_alg`. A Token Request whose client assertion is signed with a different algorithm is refused, and that holds even when the signature is valid and the key is one the Client registered.

This OpenID Provider supports `private_key_jwt` and not `client_secret_jwt`.

## Why it exists

A Client that registers one algorithm has told the server what its assertions look like. A registered key set can hold keys of several types, some kept for other uses or weaker than the one the Client signs with. Holding the Client to its registered algorithm keeps those from being used to authenticate.

## What non-compliance looks like

A Client registers RS256 and a JWK Set with an RSA key and an EC key. The server accepts an assertion signed ES256 with the EC key, because the algorithm is one the server supports and the key is in the set.

## How ProtocolSoup tests it

`AuthenticatePrivateKeyJWTWithAudiences` in `clientauth_jwt.go` compares the assertion's `alg` with the Client's `token_endpoint_auth_signing_alg` before it resolves a key and returns an error, which the Token Endpoint answers with `invalid_client`. `TestTokenEndpointRefusesAClientAssertionNotSignedWithTheRegisteredAlgorithm` registers a Client for RS256 with an RSA key and an EC key at the Client Registration Endpoint and obtains an Authorization Code for it. A Token Request at `/oidc/token` with an ES256 assertion signed by the registered EC key is answered 401 `invalid_client` with no tokens, and the same request with an RS256 assertion is answered 200 with an ID Token. `TestClientAssertionIsRefusedWhenNotSignedWithTheRegisteredAlgorithm` shows the same refusal at the OAuth 2.0 Token Endpoint, `/oauth2/token`, which answers it 400 `invalid_client`.

The captured passing exchange is `client-assertion-signed-with-the-registered-alg`. The conformance client registers a Client for private_key_jwt with token_endpoint_auth_signing_alg RS256 and a jwks that holds an RSA key and an EC key, both generated for this exchange. It obtains an Authorization Code for the Client as the End-User's user agent, which is not recorded, and redeems it at the Token Endpoint with a client assertion signed RS256 with the RSA key. The Token Endpoint answers 200 with the tokens. The Client is deleted afterwards at its Client Configuration Endpoint, which invalidates the tokens and is not recorded. The captured failing exchange is `client-assertion-signed-with-another-alg`. The conformance client registers a Client for private_key_jwt with token_endpoint_auth_signing_alg RS256 and a jwks that holds an RSA key and an EC key, both generated for this exchange. It obtains an Authorization Code for the Client as the End-User's user agent, which is not recorded, and redeems it at the Token Endpoint with a client assertion signed ES256 with the registered EC key. The Token Endpoint answers 401 invalid_client and issues nothing. The Client is deleted afterwards at its Client Configuration Endpoint, which invalidates the tokens and is not recorded.
