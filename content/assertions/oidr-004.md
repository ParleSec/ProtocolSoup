---
id: oidr-004
name: Web Clients using the implicit grant register https, not localhost
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-page-app-login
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
    sections: ["2"]
assertion_text: >-
  Web Clients using the OAuth Implicit Grant Type MUST only register URLs
  using the https scheme as redirect_uris; they MUST NOT use localhost as the
  hostname.
summary: A web Client that uses the implicit grant registers only https Redirection URIs, and none on localhost.
aliases:
  - application_type web
  - implicit grant redirect_uris
  - invalid_redirect_uri
---
## What this requires

Section 2: "Web Clients using the OAuth Implicit Grant Type MUST only register URLs using the https scheme as redirect_uris; they MUST NOT use localhost as the hostname."

`application_type` is `web` unless the Client says `native`. A web Client whose `grant_types` include `implicit`, whether it sent them or they follow from its `response_types`, may register only `https` URLs, and the host of none of them may be `localhost`.

The sentence is addressed to the Client. The next one in the specification has the Authorization Server check it, and this OpenID Provider refuses the registration.

## Why it exists

An implicit response carries tokens in the fragment of the Redirection URI, in the browser. Over plain http anyone on the path can read or change the page that receives them, and `localhost` on a shared machine is whatever process is listening there.

## What non-compliance looks like

A server registers a web Client with `response_types` `["id_token"]` and `redirect_uris` `["http://127.0.0.1:8080/callback"]`. ID Tokens for that Client are then delivered to an unprotected local port.

## How ProtocolSoup tests it

`validateRedirectURI` in `registration_validate.go` is given the application type and whether the Client uses the implicit grant. `TestRegisteredRedirectURIsConformToTheApplicationType` runs sixteen registrations through the validator. For a web Client with the implicit grant an `https` URL passes, and `http`, an `http` loopback address and `https://localhost` are each refused with `invalid_redirect_uri`. The same holds for a hybrid response type and when the implicit grant follows from `response_types` alone.

The captured passing exchange is `implicit-web-client-with-https-redirect-uri`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a web Client that uses the Implicit Flow, with response_types id_token, grant_types implicit and an https redirect_uris value. The Client Registration Endpoint answers 201 Created and returns the redirect_uris as sent. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There are two captured failing exchanges. In `implicit-web-client-with-http-redirect-uri`: The conformance client sends a Client Registration Request to the Client Registration Endpoint for a web Client that uses the Implicit Flow, with the redirect_uris value http://client.example.org/callback. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing. In `implicit-web-client-on-localhost`: The conformance client sends a Client Registration Request to the Client Registration Endpoint for a web Client that uses the Implicit Flow, with the redirect_uris value https://localhost/callback. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing.
