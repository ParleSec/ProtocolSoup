---
id: oidc-001
name: ID Token iss is the Issuer Identifier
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
related_concepts:
  - id-token
  - jwt
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  iss REQUIRED. Issuer Identifier for the Issuer of the response. The iss
  value is a case-sensitive URL using the https scheme that contains
  scheme, host, and optionally, port number and path components and no
  query or fragment components.
summary: Every ID Token names the OpenID Provider that issued it in iss, an https URL with no query or fragment.
aliases:
  - iss claim
  - ID Token issuer
  - Issuer Identifier
---
## What this requires

Section 2: "iss REQUIRED. Issuer Identifier for the Issuer of the response. The iss value is a case-sensitive URL using the https scheme that contains scheme, host, and optionally, port number and path components and no query or fragment components."

The Issuer Identifier is the name a Relying Party knows the OpenID Provider by. It is compared as a case-sensitive string, so the OpenID Provider writes it one way everywhere: in `iss`, and as `issuer` in its configuration.

## Why it exists

The Relying Party chooses the keys that verify the signature by this value, and a `sub` only means something inside it. Section 16.15 says how exact the comparison is: "OpenID Connect treats the path component of any Issuer URI as being part of the Issuer Identifier." A query or fragment has no place in a value that is also the prefix of the configuration URL.

## What non-compliance looks like

An OpenID Provider behind a proxy writes its internal host name into `iss`, or adds a trailing slash in tokens that its configuration does not have. A Relying Party that compares the two exactly rejects every ID Token.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. Its `iss` is the Issuer the deployment is configured with, the same value the configuration publishes as `issuer`. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-iss`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries iss, and its value is the Issuer the OpenID Provider's configuration is published under. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.

A local development run reaches the app over loopback http, where the Issuer Identifier and the endpoint URLs are http URLs. Production mode refuses to start unless the base URL uses https.
