---
id: oidc-057
name: UserInfo Response Content-Type is application/json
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
  The UserInfo Endpoint MUST return a content-type header to indicate
  which format is being returned. The content-type of the HTTP response
  MUST be application/json if the response body is a text JSON object; the
  response body SHOULD be encoded using UTF-8.
summary: A UserInfo Response that is a JSON object is sent as application/json.
aliases:
  - UserInfo Content-Type
  - application/json
  - UserInfo Response format
---
## What this requires

Section 5.3.2: "The UserInfo Endpoint MUST return a content-type header to indicate which format is being returned. The content-type of the HTTP response MUST be application/json if the response body is a text JSON object; the response body SHOULD be encoded using UTF-8."

The response has two possible formats, a JSON object or a JWT. The `Content-Type` header is how the Client tells which one it received.

## Why it exists

A Client registered for plain JSON and one registered for signed responses call the same endpoint. Each parses according to the header, and a wrong or missing one sends a JWT into a JSON parser or the reverse.

## What non-compliance looks like

A UserInfo Endpoint returns JSON labelled `text/plain`. A Relying Party library that switches on the media type refuses to parse it.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. The JSON response is written with `Content-Type: application/json`. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value.

The captured passing exchange is `userinfo-content-type`. The conformance client obtains an Access Token for public-app with scope openid through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by GET with the Access Token in the Authorization header as a Bearer token. The UserInfo Response is a JSON object and its Content-Type is application/json. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
