---
id: oidr-030
name: registration_client_uri is https and comes with its token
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
    sections: ["3.2"]
assertion_text: >-
  This URL MUST use the https scheme. Implementations MUST either return both
  a Client Configuration Endpoint and a Registration Access Token or neither
  of them.
summary: A Client Registration Response carries registration_client_uri and registration_access_token together, and the URL is https.
aliases:
  - registration_client_uri
  - registration_access_token
  - Client Configuration Endpoint
---
## What this requires

Section 3.2: "This URL MUST use the https scheme. Implementations MUST either return both a Client Configuration Endpoint and a Registration Access Token or neither of them."

The sentences are in the definition of `registration_client_uri`. The Client Configuration Endpoint and the Registration Access Token are a pair: the token is useless without the URL to send it to, and the URL without the token. A Client Registration Response has both or has neither.

This OpenID Provider returns both for every registration. The URL is under the Issuer, so it is `https` wherever the Issuer is, which production requires.

## Why it exists

The Registration Access Token is a bearer credential for the Client's own record. It is sent to the Client Configuration Endpoint on every call, and over plain http anyone on the path could take it.

## What non-compliance looks like

A server returns a `registration_access_token` and no `registration_client_uri`, and its documentation tells the Client to append its `client_id` to the registration endpoint.

## How ProtocolSoup tests it

`issueDynamicClient` in `registration.go` builds the URL from the Issuer, the registration path and the escaped `client_id`, and `buildRegistrationResponse` returns it beside the token. `TestRegistrationResponseReturnsTheConfigurationEndpointWithItsToken` registers Clients for `client_secret_basic`, `client_secret_post` and `none`. Each response has both members, and the URL parses as an absolute `https` URL with a host and a path and no fragment.

The captured passing exchange is `configuration-endpoint-with-its-token`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris. The Client Registration Endpoint answers 201 Created, and the response carries both registration_client_uri and registration_access_token. The URL is the Client Registration Endpoint's URL with the client_id as a path segment, under the Issuer. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
