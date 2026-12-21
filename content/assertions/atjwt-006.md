---
id: atjwt-006
name: typ header value is at+jwt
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.1"]
assertion_text: >-
  Per the definition of "typ" in Section 4.1.9 of [RFC7515], it is
  RECOMMENDED that the "application/" prefix be omitted. Therefore, the
  "typ" value used SHOULD be "at+jwt".
summary: The typ header of a JWT access token is at+jwt, the media type with its application/ prefix left off.
aliases:
  - at+jwt
  - typ without application prefix
  - access token typ value
---
## What this requires

Section 2.1: "Per the definition of "typ" in Section 4.1.9 of [RFC7515], it is RECOMMENDED that the "application/" prefix be omitted. Therefore, the "typ" value used SHOULD be "at+jwt"."

The registered media type is `application/at+jwt`. JWS allows the prefix to be dropped when the value has no other slash, to keep headers short, and this profile recommends doing so. The value an authorization server writes is therefore `at+jwt`.

## Why it exists

Both spellings mean the same thing, and Section 4 requires a resource server to accept either. Recommending one keeps tokens from different servers looking alike, and it is the shorter of the two in a header that travels with every request. A server that picks the short form matches what most resource server code compares against first.

## What non-compliance looks like

An authorization server writes `"typ":"application/at+jwt"`. This is allowed, but a resource server that compares only against `at+jwt` rejects every token, and the two teams spend a day finding out why.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. It writes `at+jwt`. `TestAccessTokenTypIsAtJWT` checks the exact value on a client credentials token and on an authorization code token.

The captured passing exchange is `typ-without-the-application-prefix`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. Its `typ` header is `at+jwt`, with the prefix omitted. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
