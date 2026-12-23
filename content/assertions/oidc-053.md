---
id: oidc-053
name: UserInfo Endpoint supports CORS
protocols:
  - oidc
use_cases:
  - single-page-app-login
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - user-agent
  - public-client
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
    sections: ["5.3"]
assertion_text: >-
  The UserInfo Endpoint SHOULD support the use of Cross-Origin Resource
  Sharing (CORS) [CORS] and/or other methods as appropriate to enable
  JavaScript Clients and other Browser-Based Clients to access it.
summary: The UserInfo Endpoint supports CORS, so a Client running in a browser can call it.
aliases:
  - UserInfo CORS
  - Cross-Origin Resource Sharing
  - browser-based Client
---
## What this requires

Section 5.3: "The UserInfo Endpoint SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable JavaScript Clients and other Browser-Based Clients to access it."

A browser lets a page read a response from another origin only when that response says so with `Access-Control-Allow-Origin`, and for a request with an `Authorization` header it asks first with a preflight.

## Why it exists

A single-page application holds its Access Token in the browser and calls the UserInfo Endpoint from there. Without CORS the browser sends the request and then withholds the response from the page.

## What non-compliance looks like

A UserInfo Endpoint sends no CORS headers. A JavaScript Client gets its tokens and then fails with a network error when it asks who the user is.

## How ProtocolSoup tests it

The UserInfo Endpoint is `/oidc/userinfo`. The server's CORS middleware answers its preflight and adds `Access-Control-Allow-Origin` for an allowed origin. The origins that may read a response are the deployment's configured allowed origins, set with `SHOWCASE_CORS_ORIGINS`. `TestAuthorizationEndpointDoesNotUseCORS` sends requests with an allowed `Origin`. The configuration, the JWK Set, the UserInfo Endpoint and the Token Endpoint answer with `Access-Control-Allow-Origin`, for the request and for its preflight. The Authorization Endpoint answers with its sign-in page and no `Access-Control-` header, and its preflight gets none either.

The captured passing exchange is `userinfo-cross-origin`. The conformance client obtains an Access Token for public-app through the Authorization Code Flow, which is not recorded, and sends the UserInfo Request a browser-based Client at an allowed origin sends: a GET with the Access Token as a Bearer token and an Origin header. The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it. The Access Token is revoked before the run ends. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
