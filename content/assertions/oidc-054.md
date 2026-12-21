---
id: oidc-054
name: UserInfo Claims are the members of a JSON object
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.3.2"]
assertion_text: >-
  The UserInfo Claims MUST be returned as the members of a JSON object
  unless a signed or encrypted response was requested during Client
  Registration.
summary: The UserInfo Response is a JSON object whose members are the Claims, unless the Client registered for a signed or encrypted one.
aliases:
  - UserInfo Response
  - UserInfo Claims
  - JSON object
---
## What this requires

Section 5.3.2: "The UserInfo Claims MUST be returned as the members of a JSON object unless a signed or encrypted response was requested during Client Registration."

Each Claim is a top-level member: `sub`, `name`, `email` and so on. There is no wrapper object and no array.

## Why it exists

One shape means a Client reads Claims from any OpenID Provider the same way. The registration exception exists because a Client that wants proof of origin for the Claims asks for a JWT, and then gets one.

## What non-compliance looks like

An OpenID Provider wraps the Claims in a `data` member, or returns an array of name and value pairs. Standard Relying Party libraries find no `sub` and reject the response.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. It writes the Claims the Access Token's scope and the `claims` parameter call for as one JSON object. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value.

The captured passing exchange is `userinfo-json-object`. The conformance client obtains an Access Token for public-app with scope openid profile email through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by GET with the Access Token in the Authorization header as a Bearer token. The body of the UserInfo Response is one JSON object whose members are the Claims. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
