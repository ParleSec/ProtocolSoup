---
id: oidr-033
name: registration_client_uri is the fully qualified endpoint URL
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.1"]
assertion_text: >-
  If a Client Configuration Endpoint and a Registration Access Token are
  returned by the initial registration of the Client, the Authorization Server
  MUST provide the Client with the fully qualified URL in the
  registration_client_uri element of the Client Registration Response, per
  Section 3.2. The Authorization Server MUST NOT expect the Client to
  construct or discover this URL on its own.
summary: registration_client_uri is the complete URL of the Client's own configuration endpoint. The Client uses it as given and builds nothing.
aliases:
  - registration_client_uri
  - Client Configuration Endpoint
  - fully qualified URL
---
## What this requires

Section 4.1: "If a Client Configuration Endpoint and a Registration Access Token are returned by the initial registration of the Client, the Authorization Server MUST provide the Client with the fully qualified URL in the registration_client_uri element of the Client Registration Response, per Section 3.2. The Authorization Server MUST NOT expect the Client to construct or discover this URL on its own."

The Client is handed an absolute URL it can call without knowing how the server lays out its paths. The same section tells the Client to "use the URL as given by the server".

This OpenID Provider forms it the way the specification recommends, from the Client Registration Endpoint's URL and the `client_id` as a path segment.

## Why it exists

Providers put this endpoint in different places: a path segment, a query parameter, or the registration endpoint itself. A Client that guesses is right for one provider and wrong for the next.

## What non-compliance looks like

A server returns `registration_client_uri` as a relative path, or as a template with a placeholder for the `client_id`.

## How ProtocolSoup tests it

`issueDynamicClient` in `registration.go` builds the URL once and stores it on the Client. `TestRegistrationResponseReturnsTheConfigurationEndpointWithItsToken` checks that the member is the Issuer followed by `/oidc/register/` and the `client_id`, then sends a GET to that exact string with the Registration Access Token and gets the Client's own registration back.

The captured passing exchange is `configuration-endpoint-url-used-as-given`. The conformance client sends a Client Registration Request to the Client Registration Endpoint, then sends a GET with the Registration Access Token to the registration_client_uri of the response, exactly as it was given. The URL is absolute, and the read is answered 200 with the registration of the same client_id. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
