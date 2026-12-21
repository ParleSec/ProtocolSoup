---
id: oidd-024
name: issuer is identical to the iss of ID Tokens
protocols:
  - oidc
use_cases:
  - discovery
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - metadata-discovery
problem_domains:
  - discovery
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["4.3"]
assertion_text: >-
  This MUST also be identical to the iss Claim value in ID Tokens issued
  from this Issuer.
summary: The issuer in the configuration is exactly the iss of the ID Tokens the OpenID Provider issues.
aliases:
  - issuer and iss
  - issuer validation
  - ID Token iss
---
## What this requires

Section 4.3: "This MUST also be identical to the iss Claim value in ID Tokens issued from this Issuer."

Three values have to be the same string: the Issuer the Relying Party started from, `issuer` in the document, and `iss` in each ID Token.

## Why it exists

Section 7.2 describes the attack the comparison stops: "An attacker may also attempt to impersonate an OpenID Provider by publishing a Discovery document that contains an issuer Claim using the Issuer URL of the OP being impersonated, but with its own endpoints and signing keys." The keys in a configuration may only vouch for ID Tokens that name the same Issuer.

## What non-compliance looks like

An OpenID Provider publishes `issuer` as its public URL and signs ID Tokens with an internal one in `iss`. Every Relying Party that validates rejects every token.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. `issuer` and the `iss` of ID Tokens both come from the one base URL the deployment is configured with. `TestProviderConfigurationResponseIsAJSONObjectNamingTheIDTokenIssuer` requests the configuration and gets 200 with `Content-Type: application/json` and a JSON object, whose `issuer` equals the `iss` of an ID Token the OpenID Provider then issues. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-iss-is-the-configuration-issuer`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. It then requests the OpenID Provider's configuration. The iss of the ID Token is identical to the issuer of the configuration. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
