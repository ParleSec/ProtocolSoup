---
id: oidc-056
name: UserInfo Response always carries sub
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
  The sub (subject) Claim MUST always be returned in the UserInfo
  Response.
summary: Every UserInfo Response carries sub.
aliases:
  - UserInfo sub
  - Subject Identifier
  - token substitution
---
## What this requires

Section 5.3.2: "The sub (subject) Claim MUST always be returned in the UserInfo Response."

Whatever the scope, even `openid` alone, the response names the End-User the Claims are about.

## Why it exists

The Client has to check that the Claims belong to the person in the ID Token. Section 5.3.2 tells it to: "The sub Claim in the UserInfo Response MUST be verified to exactly match the sub Claim in the ID Token; if they do not match, the UserInfo Response values MUST NOT be used." That check needs a `sub` to compare.

## What non-compliance looks like

An OpenID Provider returns `sub` only in the ID Token. A Client whose Access Token was swapped in transit reads another user's email address and cannot notice.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. `sub` comes from the validated Access Token, and it is the same value the Client received in the ID Token. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value. `TestUserInfoReturnsSubjectForValidToken` calls the UserInfo Endpoint with a valid Access Token and finds the token's subject as `sub`.

The captured passing exchange is `userinfo-sub`. The conformance client obtains an Access Token for public-app with scope openid through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by GET with the Access Token in the Authorization header as a Bearer token. The UserInfo Response carries sub, with the value of the sub Claim of the ID Token issued with the Access Token. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
