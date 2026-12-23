---
id: oidc-058
name: Signed UserInfo Response Content-Type is application/jwt
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - delegated-api-access
actors:
  - identity-provider
  - relying-party
patterns:
  - bearer
  - signed-assertion
problem_domains:
  - authentication
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.3.2"]
assertion_text: >-
  If the UserInfo Response is signed and/or encrypted, then the Claims are
  returned in a JWT and the content-type MUST be application/jwt.
summary: A signed UserInfo Response is a JWT, sent as application/jwt.
aliases:
  - signed UserInfo Response
  - application/jwt
  - userinfo_signed_response_alg
---
## What this requires

Section 5.3.2: "If the UserInfo Response is signed and/or encrypted, then the Claims are returned in a JWT and the content-type MUST be application/jwt."

A Client asks for a signed response when it registers, with `userinfo_signed_response_alg`. From then on the body is a compact JWT and the header says so.

## Why it exists

The header is the only thing that tells the Client to verify a signature before it reads the Claims. A JWT labelled as JSON fails to parse, and JSON labelled as a JWT fails to verify.

## What non-compliance looks like

An OpenID Provider signs the response and still labels it `application/json`. The Client's JSON parser fails on the first character.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. For a Client registered with `userinfo_signed_response_alg` it signs the Claims with the OpenID Provider's key and writes `Content-Type: application/jwt`. `TestSignedUserInfoReturnsJWT` registers a Client with `userinfo_signed_response_alg`, calls the UserInfo Endpoint with its Access Token, and gets `Content-Type: application/jwt` and a JWT whose signature verifies and whose `iss` is the Issuer and `aud` the Client.

There is no captured exchange. The exchange needs a Client registered for it at the Dynamic Client Registration Endpoint. A successful registration returns a client_secret and a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
