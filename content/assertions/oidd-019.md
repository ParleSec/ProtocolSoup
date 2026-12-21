---
id: oidd-019
name: openid-configuration endpoint supports CORS
protocols:
  - oidc
use_cases:
  - discovery
  - single-page-app-login
actors:
  - identity-provider
  - relying-party
  - user-agent
  - public-client
patterns:
  - metadata-discovery
problem_domains:
  - discovery
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["4"]
assertion_text: >-
  The openid-configuration endpoint SHOULD support the use of Cross-Origin
  Resource Sharing (CORS) [CORS] and/or other methods as appropriate to
  enable JavaScript Clients and other Browser-Based Clients to access it.
summary: The configuration endpoint supports CORS, so a Client running in a browser can read it.
aliases:
  - openid-configuration CORS
  - Cross-Origin Resource Sharing
  - browser-based Clients
---
## What this requires

Section 4: "The openid-configuration endpoint SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable JavaScript Clients and other Browser-Based Clients to access it."

A browser lets a page read a response from another origin only when the response allows it with `Access-Control-Allow-Origin`. A Client that runs as JavaScript in the browser is always on another origin than the OpenID Provider.

## Why it exists

Discovery is the first thing a browser-based Client does. If the browser withholds the document, the Client never learns where any other endpoint is.

## What non-compliance looks like

An OpenID Provider serves its configuration with no CORS headers. A single-page application configured with only the Issuer cannot start.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The server's CORS middleware adds `Access-Control-Allow-Origin` for an allowed origin. The origins that may read a response are the deployment's configured allowed origins, set with `SHOWCASE_CORS_ORIGINS`. `TestAuthorizationEndpointDoesNotUseCORS` sends requests with an allowed `Origin`. The configuration, the JWK Set, the UserInfo Endpoint and the Token Endpoint answer with `Access-Control-Allow-Origin`, for the request and for its preflight. The Authorization Endpoint answers with its sign-in page and no `Access-Control-` header, and its preflight gets none either.

The captured passing exchange is `configuration-cross-origin`. The conformance client sends the request a browser-based Client at an allowed origin sends for the OpenID Provider's configuration: a GET with an Origin header. The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
