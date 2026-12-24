---
id: oidr-023
name: The Client Registration Endpoint supports CORS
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
    sections: ["3"]
assertion_text: >-
  The Client Registration Endpoint SHOULD support the use of Cross-Origin
  Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable
  JavaScript Clients and other Browser-Based Clients to access it.
summary: "A browser-based Client at an allowed origin can register: the Registration Endpoint answers the preflight and the POST with CORS headers for that origin."
aliases:
  - CORS
  - Access-Control-Allow-Origin
  - registration endpoint
---
## What this requires

Section 3: "The Client Registration Endpoint SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable JavaScript Clients and other Browser-Based Clients to access it."

A registration is a POST with a JSON body. A browser sends a preflight request before a script may send that, and lets the script read the answer only when the response names the script's origin. The Client Registration Endpoint answers both.

The origins this deployment allows are its configured ones, not every origin.

## Why it exists

A Client that runs entirely in the browser has no server of its own to register through. Without CORS the browser blocks the request before the Registration Endpoint sees it.

## What non-compliance looks like

The server answers `OPTIONS /oidc/register` with 405, or answers the POST without `Access-Control-Allow-Origin`. The registration may even succeed on the server, and the script is never allowed to read the `client_id`.

## How ProtocolSoup tests it

CORS is applied to every route but the Authorization Endpoint by `corspolicy.ExceptAuthorizationEndpoint`, in the single-process server and in the gateway. `TestClientRegistrationAndConfigurationEndpointsSupportCORS` sends the preflight for a POST with a `Content-Type` header from an allowed origin and reads that origin, POST and the header back in the answer. It then posts a registration with the `Origin` header and gets 201 with `Access-Control-Allow-Origin` set to the origin.

The captured passing exchange is `registration-from-a-browser-based-client`. The conformance client sends the two requests a browser sends for a Client at an allowed origin that registers itself: the preflight request for a POST with a Content-Type header, then the Client Registration Request with the Origin header. Both responses name the origin in Access-Control-Allow-Origin, the preflight response allows POST and the Content-Type header, and the registration is answered 201 Created. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
