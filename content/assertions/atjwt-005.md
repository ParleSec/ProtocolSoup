---
id: atjwt-005
name: typ header declares a JWT access token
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
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.1"]
assertion_text: >-
  JWT access tokens MUST include this media type in the "typ" header
  parameter to explicitly declare that the JWT represents an access token
  complying with this profile.
summary: A JWT access token declares what it is in its typ header parameter.
aliases:
  - typ at+jwt
  - explicit typing access token
  - application/at+jwt
---
## What this requires

Section 2.1 registers a media type and then requires its use: "JWT access tokens MUST include this media type in the "typ" header parameter to explicitly declare that the JWT represents an access token complying with this profile."

"This media type" is `application/at+jwt`. The header parameter `typ` is where a JWT says what kind of object it is, and under this profile it is not optional. A token with no `typ`, or with the generic value `JWT`, is not a JWT access token of this profile.

## Why it exists

Section 5 explains the purpose: "The explicit typing required in this profile, in line with the recommendations in [RFC8725], helps the resource server to distinguish between JWT access tokens and OpenID Connect ID Tokens."

An ID Token and an access token from the same server are signed by the same keys and share most claims. Without a type, a resource server that checks only signature, issuer and expiry accepts an ID Token as if it granted access.

## What non-compliance looks like

An authorization server issues access tokens with `"typ":"JWT"`, as most JWT libraries do by default. Its ID Tokens carry the same value. A client's ID Token, sent to the API by mistake or by an attacker, passes every check the API makes.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. The header is set there for every grant. `TestAccessTokenTypIsAtJWT` obtains one token with the client credentials grant and one with the authorization code grant and checks that `typ` is `at+jwt` on both.

The captured passing exchange is `typ-declares-an-access-token`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `typ` header is `at+jwt`. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it. The resource server's refusal of a token with another type is shown under ATJWT-026.
