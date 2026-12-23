---
id: oidc-052
name: UserInfo Endpoint accepts Bearer Access Tokens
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
  The UserInfo Endpoint MUST accept Access Tokens as OAuth 2.0 Bearer
  Token Usage [RFC6750].
summary: The UserInfo Endpoint takes the Access Token as a Bearer token, as RFC 6750 defines, and answers a request without one with 401.
aliases:
  - Bearer token
  - UserInfo Access Token
  - Authorization header
---
## What this requires

Section 5.3: "The UserInfo Endpoint MUST accept Access Tokens as OAuth 2.0 Bearer Token Usage [RFC6750]."

RFC 6750 gives the `Authorization: Bearer` header as the method every resource server supports, and the form-encoded body parameter `access_token` as a second one. A request with no valid token gets 401 and a `WWW-Authenticate: Bearer` challenge.

## Why it exists

The UserInfo Endpoint is an OAuth 2.0 protected resource. Using the standard way to present a token means any OAuth 2.0 client library can call it, and the standard challenge tells the Client why a call failed.

## What non-compliance looks like

A UserInfo Endpoint expects the token in a query parameter of its own naming. Standard libraries that send the header get 401, and tokens end up in server logs.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. It reads the token from the `Authorization` header or, for a POST, from the form body, validates it, and refuses a missing or invalid one with 401 and a `WWW-Authenticate: Bearer` challenge. `TestUserInfoRequiresBearerToken` calls the UserInfo Endpoint with no token, with an Authorization header that is not Bearer, and with a Bearer value that is no token, and gets 401 each time. `TestUserInfoResponseIsAJSONObjectOverGETAndPOST` calls the UserInfo Endpoint by GET and by POST with a Bearer Access Token for the scope `openid`: both answer 200 with `Content-Type: application/json`, a JSON object that carries `sub`, and no member with a null or empty value. `TestUserInfoAcceptsAccessTokenInPostBody` sends the Access Token as the `access_token` form parameter of a POST and gets the Claims for its scope.

The captured passing exchange is `userinfo-with-bearer-token`. The conformance client obtains an Access Token for public-app with scope openid through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by GET with the Access Token in the Authorization header as a Bearer token. The UserInfo Endpoint answers 200 with the Claims. The Access Token is revoked before the run ends. The captured failing exchange is `userinfo-without-access-token`. The conformance client sends a UserInfo Request with no Access Token. The UserInfo Endpoint answers 401 with a WWW-Authenticate: Bearer challenge.
