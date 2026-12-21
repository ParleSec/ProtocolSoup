---
id: oidc-059
name: Signed UserInfo Response carries iss and aud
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
  If signed, the UserInfo Response MUST contain the Claims iss (issuer)
  and aud (audience) as members. The iss value MUST be the OP's Issuer
  Identifier URL. The aud value MUST be or include the RP's Client ID
  value.
summary: A signed UserInfo Response names the OpenID Provider in iss and the Client in aud.
aliases:
  - signed UserInfo iss and aud
  - UserInfo JWT
  - audience
---
## What this requires

Section 5.3.2: "If signed, the UserInfo Response MUST contain the Claims iss (issuer) and aud (audience) as members. The iss value MUST be the OP's Issuer Identifier URL. The aud value MUST be or include the RP's Client ID value."

A plain JSON response is authenticated by the TLS connection it came over. A signed one may be kept and shown to someone else, and so has to say inside itself who made it and for whom.

## Why it exists

A signature without `iss` and `aud` proves only that somebody signed some Claims. With them, a Client can reject a UserInfo JWT that was issued by a different provider or to a different Client and replayed.

## What non-compliance looks like

An OpenID Provider signs only the Claims about the End-User. A UserInfo JWT obtained by one Client is presented to another, which has no way to see it was not the audience.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. The signed response adds `iss`, the Issuer, and `aud`, the `client_id` of the Access Token, to the Claims before signing. `TestSignedUserInfoReturnsJWT` registers a Client with `userinfo_signed_response_alg`, calls the UserInfo Endpoint with its Access Token, and gets `Content-Type: application/jwt` and a JWT whose signature verifies and whose `iss` is the Issuer and `aud` the Client.

There is no captured exchange. The exchange needs a Client registered for it at the Dynamic Client Registration Endpoint. A successful registration returns a client_secret and a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider.
