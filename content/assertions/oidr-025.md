---
id: oidr-025
name: Values the server substituted are stated in the registration response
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
  The Authorization Server MAY reject or replace any of the Client's requested
  field values, other than the redirect_uris value, and substitute them with
  suitable values. If this happens, the Authorization Server MUST include
  these fields in the response to the Client.
summary: Whatever the server fills in or changes for a Client comes back in the Client Registration Response. redirect_uris are never changed.
aliases:
  - Client Registration Response
  - default metadata values
  - redirect_uris
---
## What this requires

Section 3.2: "The Authorization Server MAY reject or replace any of the Client's requested field values, other than the redirect_uris value, and substitute them with suitable values. If this happens, the Authorization Server MUST include these fields in the response to the Client."

The Client learns what was registered from the response, not from its own request. Every value the server supplied or changed is in it. `redirect_uris` is the one member the server may not replace: it registers them as sent or refuses the request.

This OpenID Provider refuses a value it does not accept and does not quietly replace it. What it does supply are the defaults for members the Client left out, and its own form of a few values: a `response_types` element is put in a fixed order and duplicates are dropped, the grant types the response types need are filled in, `openid` is added to a `scope` that lacks it, and surrounding white space is removed from URL and algorithm values.

## Why it exists

A Client configures itself from its registration. If the server registered `client_secret_basic` where the Client asked for nothing, or reordered a response type, the Client has to be told or its next request will not match what the server holds.

## What non-compliance looks like

A server applies its defaults and returns only the members the Client sent. The Client does not know which authentication method or which grant types it was registered with.

## How ProtocolSoup tests it

`buildRegistrationResponse` in `registration.go` writes the stored Client, defaults included. `TestRegistrationResponseIncludesTheValuesTheServerSubstituted` registers a Client with nothing but two Redirection URIs. The response states `response_types`, `grant_types`, `application_type`, `token_endpoint_auth_method`, `subject_type`, `id_token_signed_response_alg`, `client_name` and `scope`, and returns the Redirection URIs as sent. A second registration sends one response type out of order and `code` twice, and a scope without `openid`. The response states the reordered response type and a single `code`, both grant types and the scope with `openid`.

The captured passing exchange is `registration-response-states-the-defaults`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris and nothing else. The Client Registration Endpoint answers 201 Created, and the response states the values the OpenID Provider registered for the members the request left out: response_types, grant_types, application_type, token_endpoint_auth_method, subject_type and id_token_signed_response_alg. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
