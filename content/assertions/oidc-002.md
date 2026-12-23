---
id: oidc-002
name: ID Token sub identifies the End-User in at most 255 characters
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
  sub REQUIRED. Subject Identifier. A locally unique and never reassigned
  identifier within the Issuer for the End-User, which is intended to be
  consumed by the Client, e.g., 24400320 or
  AItOawmwtWwcT0k51BayewNvutrJUqsvl6qs7A4. It MUST NOT exceed 255 ASCII
  [RFC20] characters in length.
summary: Every ID Token carries sub, an identifier for the End-User that is unique within the Issuer, never reassigned, and at most 255 ASCII characters.
aliases:
  - sub claim
  - Subject Identifier
  - ID Token subject
---
## What this requires

Section 2: "sub REQUIRED. Subject Identifier. A locally unique and never reassigned identifier within the Issuer for the End-User, which is intended to be consumed by the Client, e.g., 24400320 or AItOawmwtWwcT0k51BayewNvutrJUqsvl6qs7A4. It MUST NOT exceed 255 ASCII [RFC20] characters in length."

`sub` is the only Claim a Relying Party may use as the key for an account, and only together with `iss`. It is a case-sensitive string. An email address or a name can change hands; a Subject Identifier never does.

## Why it exists

A Relying Party stores `sub` and looks the End-User up by it at every later sign-in. If the value could be given to a second person, that person would open the first one's account. The length limit lets a Relying Party size the column it stores the value in.

## What non-compliance looks like

An OpenID Provider uses the End-User's email address as `sub`. When the address is released and given to a new employee, every Relying Party signs that employee in to the old account.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. `sub` is the demo user's identifier, or for a Client registered for pairwise Subject Identifiers a value derived for that Client's sector. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-sub`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries sub, a string of at most 255 ASCII characters. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
