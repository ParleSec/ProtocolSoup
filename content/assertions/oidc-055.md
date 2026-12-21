---
id: oidc-055
name: A Claim that is not returned is omitted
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
problem_domains:
  - authentication
  - authorization
related_concepts:
  - access-token
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.3.2"]
assertion_text: >-
  If a Claim is not returned, that Claim Name SHOULD be omitted from the
  JSON object representing the Claims; it SHOULD NOT be present with a
  null or empty string value.
summary: A Claim the OpenID Provider does not return is left out of the UserInfo Response. It is not sent as null or as an empty string.
aliases:
  - omitted Claims
  - null Claim value
  - UserInfo Response
---
## What this requires

Section 5.3.2: "If a Claim is not returned, that Claim Name SHOULD be omitted from the JSON object representing the Claims; it SHOULD NOT be present with a null or empty string value."

A missing member means not returned, for whatever reason: not requested, not consented to, or not held. No other signal is needed.

## Why it exists

A Client cannot tell a null that means withheld from a null that means the user has none, and code that expects a string breaks on it. Leaving the member out has one meaning and no type to trip over.

## What non-compliance looks like

An OpenID Provider returns every Claim it knows, with null for those out of scope. A Relying Party overwrites the phone number it had on file with null.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. Claims are added to the response only when the End-User has a value for them, so no member is null or empty. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value.

The captured passing exchange is `userinfo-omits-claims-not-returned`. The conformance client obtains an Access Token for public-app with scope openid through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by GET with the Access Token in the Authorization header as a Bearer token. The scope asks for no profile or email Claims. The UserInfo Response leaves those Claim Names out, and no member has a null or empty string value. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
