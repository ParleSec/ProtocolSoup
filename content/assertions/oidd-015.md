---
id: oidd-015
name: Endpoints Clients access directly support CORS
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
    sections: ["3"]
assertion_text: >-
  The Token Endpoint, UserInfo Endpoint, jwks_uri endpoint, Dynamic Client
  Registration Endpoint, and any other endpoints directly accessed by
  Clients SHOULD support the use of Cross-Origin Resource Sharing (CORS)
  [CORS] and/or other methods as appropriate to enable JavaScript Clients
  and other Browser-Based Clients to access them.
summary: The endpoints a Client calls directly, the Token Endpoint, UserInfo Endpoint, jwks_uri and registration endpoint, support CORS.
aliases:
  - CORS
  - Cross-Origin Resource Sharing
  - browser-based Clients
---
## What this requires

Section 3: "The Token Endpoint, UserInfo Endpoint, jwks_uri endpoint, Dynamic Client Registration Endpoint, and any other endpoints directly accessed by Clients SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable JavaScript Clients and other Browser-Based Clients to access them."

A browser lets a page read a response from another origin only when the response allows it with `Access-Control-Allow-Origin`. A Client that runs as JavaScript in the browser is always on another origin than the OpenID Provider.

## Why it exists

A single-page application redeems its code, fetches keys and reads Claims from the browser. Each of those is a cross-origin request, and without CORS the browser withholds every response.

## What non-compliance looks like

An OpenID Provider enables CORS on its configuration document only. A JavaScript Client discovers the provider and then fails at the Token Endpoint with an error the browser will not let it read.

## How ProtocolSoup tests it

CORS is applied by one middleware in `internal/core/server.go`, and by the gateway for the split services, to every endpoint but the Authorization Endpoint. The origins that may read a response are the deployment's configured allowed origins, set with `SHOWCASE_CORS_ORIGINS`. `TestAuthorizationEndpointDoesNotUseCORS` sends requests with an allowed `Origin`. The configuration, the JWK Set, the UserInfo Endpoint and the Token Endpoint answer with `Access-Control-Allow-Origin`, for the request and for its preflight. The Authorization Endpoint answers with its sign-in page and no `Access-Control-` header, and its preflight gets none either. `TestGatewayDoesNotUseCORSAtTheAuthorizationEndpoint` runs the same check at the gateway that fronts the split services, which applies CORS itself.

The captured passing exchange is `jwk-set-cross-origin`. The conformance client sends the request a browser-based Client at an allowed origin sends for the JWK Set: a GET of the jwks_uri with an Origin header. The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
