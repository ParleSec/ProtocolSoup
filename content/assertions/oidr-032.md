---
id: oidr-032
name: The Client Configuration Endpoint supports CORS
protocols:
  - oidc
use_cases:
  - single-page-app-login
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4"]
assertion_text: >-
  The Client Configuration Endpoint SHOULD support the use of Cross-Origin
  Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable
  JavaScript Clients and other Browser-Based Clients to access it.
summary: "A browser-based Client at an allowed origin can read its registration: the Client Configuration Endpoint answers the preflight for the Authorization header and the request itself with CORS headers."
aliases:
  - CORS
  - Access-Control-Allow-Headers
  - Client Configuration Endpoint
---
## What this requires

Section 4: "The Client Configuration Endpoint SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable JavaScript Clients and other Browser-Based Clients to access it."

Every call to the Client Configuration Endpoint carries the Registration Access Token in the `Authorization` header. A browser sends a preflight request before a script may send that header, so the endpoint has to allow it, and has to name the script's origin on the response.

This deployment also exposes `WWW-Authenticate` to scripts, so a browser-based Client can read why a call was refused.

## Why it exists

A Client that registered from the browser manages its registration from the browser too. Without CORS on this endpoint it could register and then never read or check what it registered.

## What non-compliance looks like

The preflight for `GET` with `Authorization` is answered without `Access-Control-Allow-Headers`. The browser never sends the read.

## How ProtocolSoup tests it

CORS is applied to every route but the Authorization Endpoint by `corspolicy.ExceptAuthorizationEndpoint`. `TestClientRegistrationAndConfigurationEndpointsSupportCORS` registers a Client from an allowed origin and takes the path of its `registration_client_uri`. The preflight for a GET with the `Authorization` header is answered with the origin, the method and the header. The read with the token is answered 200 with `Access-Control-Allow-Origin`, and a read with another token is answered 401 with the origin and with `WWW-Authenticate` among the exposed headers.

The captured passing exchange is `configuration-endpoint-from-a-browser-based-client`. The conformance client registers a Client, which is not recorded, and sends the two requests a browser sends for a Client at an allowed origin that reads its registration: the preflight request for a GET with an Authorization header, then the Client Read Request with the Registration Access Token and the Origin header. Both responses name the origin in Access-Control-Allow-Origin, the preflight response allows GET and the Authorization header, and the read is answered 200. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
