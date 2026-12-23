---
id: oidr-026
name: Fields the server does not understand are ignored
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
  An Authorization Server MAY ignore values provided by the client and MUST
  ignore any fields sent by the Client that it does not understand.
summary: A Client Registration Request with members this OpenID Provider does not know registers as if they were not there. They are not stored and not returned.
aliases:
  - unknown Client Metadata
  - extension metadata
  - Client Registration Request
---
## What this requires

Section 3.2: "An Authorization Server MAY ignore values provided by the client and MUST ignore any fields sent by the Client that it does not understand."

A registration request may carry Client Metadata from other specifications, or from a newer version of this one. The server registers the Client from the members it knows and takes no action on the rest. It does not refuse the request because of them.

A member name is compared exactly. `Redirect_Uris` is not `redirect_uris`, and is ignored like any other member the server does not understand.

## Why it exists

Client Metadata is extended all the time. A Client that sends one request to many providers cannot know which extensions each supports, and a provider that refused unknown members would break every time a Client adopted a new one.

## What non-compliance looks like

A server answers `invalid_client_metadata` for a request with a member it has not heard of. Or it treats a member with a similar name, such as `redirect_uri` or `Redirect_Uris`, as if it were `redirect_uris`.

## How ProtocolSoup tests it

`decodeRegistrationRequest` in `registration_validate.go` keeps the members whose names are exactly those the provider understands and drops every other before it decodes the body. `TestRegistrationIgnoresFieldsItDoesNotUnderstand` registers a Client with fifteen such members beside `redirect_uris` and `client_name`: a string, a number, an object, an array, a `null`, a language-tagged name, members named `redirect_uri` and `Redirect_Uris_`, and five whose names differ from a Client Metadata name only in letter case, such as `Redirect_Uris` and `APPLICATION_TYPE`. The answer is 201, none of the fifteen is in the response, the stored Redirection URIs are the ones in `redirect_uris`, and `application_type` and `token_endpoint_auth_method` have their default values.

The captured passing exchange is `registration-with-fields-not-understood`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris and two members this OpenID Provider does not understand, ps_field_not_understood and ps_object_not_understood. The Client Registration Endpoint answers 201 Created, and the response carries neither member. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
