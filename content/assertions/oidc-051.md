---
id: oidc-051
name: UserInfo Endpoint supports GET and POST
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
    sections: ["5.3"]
assertion_text: >-
  The UserInfo Endpoint MUST support the use of the HTTP GET and HTTP POST
  methods defined in RFC 7231 [RFC7231].
summary: The UserInfo Endpoint answers both GET and POST.
aliases:
  - UserInfo Endpoint methods
  - UserInfo Request
  - GET and POST
---
## What this requires

Section 5.3: "The UserInfo Endpoint MUST support the use of the HTTP GET and HTTP POST methods defined in RFC 7231 [RFC7231]."

The response is the same for either method. With POST the Access Token may also travel in the body.

## Why it exists

Client libraries differ in which method they use, and RFC 6750 lets a Client that cannot set headers send the token in a form body, which needs POST. An endpoint that answered one method would lock out the Clients written for the other.

## What non-compliance looks like

A UserInfo Endpoint is routed for GET only and answers POST with 405. A Relying Party library that posts the UserInfo Request cannot read any Claims.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. The same handler is registered for GET and POST. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value. `TestUserInfoAcceptsAccessTokenInPostBody` sends the Access Token as the `access_token` form parameter of a POST and gets the Claims for its scope.

The captured passing exchange is `userinfo-by-post`. The conformance client obtains an Access Token for public-app with scope openid through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by POST with the Access Token in the Authorization header as a Bearer token. The UserInfo Endpoint answers 200 with the Claims. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
