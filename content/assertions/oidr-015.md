---
id: oidr-015
name: none is not the ID Token alg for the Authorization Endpoint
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  The value none MUST NOT be used as the ID Token alg value unless the Client
  uses only Response Types that return no ID Token from the Authorization
  Endpoint (such as when only using the Authorization Code Flow).
summary: An ID Token returned from the Authorization Endpoint is never unsigned. This OpenID Provider signs every ID Token with RS256 and registers none for no Client.
aliases:
  - id_token_signed_response_alg
  - alg none
  - unsigned ID Token
---
## What this requires

Section 2: "The value none MUST NOT be used as the ID Token alg value unless the Client uses only Response Types that return no ID Token from the Authorization Endpoint (such as when only using the Authorization Code Flow)."

An unsigned ID Token is tolerable only where the Client receives it directly from the Token Endpoint over TLS. From the Authorization Endpoint it travels through the browser, so it has to be signed.

This OpenID Provider goes further than the sentence asks. It signs every ID Token with RS256, and it refuses `none` as `id_token_signed_response_alg` for every Client, the ones that use only the Authorization Code Flow included. The default, when the member is left out, is RS256.

## Why it exists

An ID Token that arrives in a redirect has passed through the user agent, where anything can rewrite it. Its signature is the only thing that tells the Client the OpenID Provider wrote it.

## What non-compliance looks like

A server registers `id_token_signed_response_alg` `none` for a Client with `response_types` `["id_token"]` and returns ID Tokens with an empty signature in the fragment.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` accepts only RS256 for `id_token_signed_response_alg`. `TestIDTokenSignedResponseAlgNoneIsNotRegistered` tries `none` with five response types, four that return an ID Token from the Authorization Endpoint and `code`. Each is answered 400 `invalid_client_metadata`, and the same request without the member registers with RS256 in the response. It then runs the Implicit Flow for a registered Client and reads RS256 in the JOSE Header of the ID Token in the fragment.

The captured passing exchange is `id-token-alg-defaults-to-rs256`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with no id_token_signed_response_alg. The Client Registration Endpoint answers 201 Created, and the response states id_token_signed_response_alg RS256. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `id-token-alg-none-for-the-implicit-flow`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with response_types id_token, grant_types implicit and id_token_signed_response_alg none. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
