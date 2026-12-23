---
id: oidd-016
name: Authorization Endpoint does not use CORS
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
normative_level: NOT RECOMMENDED
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["3"]
assertion_text: >-
  The use of CORS at the Authorization Endpoint is NOT RECOMMENDED as it
  is redirected to by the client and not directly accessed.
summary: The Authorization Endpoint does not use CORS. A Client redirects the browser there and never reads it from script.
aliases:
  - Authorization Endpoint CORS
  - NOT RECOMMENDED
  - redirect endpoint
---
## What this requires

Section 3: "The use of CORS at the Authorization Endpoint is NOT RECOMMENDED as it is redirected to by the client and not directly accessed."

NOT RECOMMENDED carries the weight of SHOULD NOT. The browser navigates to the Authorization Endpoint as a top-level page. No script on the Client's origin has a reason to fetch it.

## Why it exists

CORS headers on the Authorization Endpoint would let a page on an allowed origin call it with the End-User's session cookie and read the answer, a silent sign-in from script with no navigation the user can see. The endpoint works without the headers, so they are left off.

## What non-compliance looks like

An OpenID Provider applies a permissive CORS policy to every route. Script on an allowed origin sends `prompt=none` requests with the user's cookies and reads the redirect target.

## How ProtocolSoup tests it

`internal/corspolicy` wraps the CORS middleware of the server and of the gateway so that `/oidc/authorize` is passed through untouched: no `Access-Control-` header on its responses and no answer to a preflight. `TestAuthorizationEndpointDoesNotUseCORS` sends requests with an allowed `Origin`. The configuration, the JWK Set, the UserInfo Endpoint and the Token Endpoint answer with `Access-Control-Allow-Origin`, for the request and for its preflight. The Authorization Endpoint answers with its sign-in page and no `Access-Control-` header, and its preflight gets none either. `TestGatewayDoesNotUseCORSAtTheAuthorizationEndpoint` runs the same check at the gateway that fronts the split services, which applies CORS itself.

The captured passing exchange is `authorization-endpoint-without-cors`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with an Origin header added, as a cross-origin script would send it. The OpenID Provider answers with its sign-in page and no Access-Control response header, so a browser does not let a script on another origin read the response. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
