---
id: oidr-001
name: redirect_uris is required in a registration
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
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  redirect_uris REQUIRED. Array of Redirection URI values used by the Client.
summary: A Client Registration Request has to carry redirect_uris. This OpenID Provider refuses one without them with invalid_redirect_uri.
aliases:
  - redirect_uris
  - invalid_redirect_uri
  - Client Registration Request
---
## What this requires

Section 2: "redirect_uris REQUIRED. Array of Redirection URI values used by the Client."

Every Client that registers states where its Authentication Responses may be sent. The member is an array, and it has to hold at least one value: a request that leaves `redirect_uris` out, sends an empty array or sends `null` registers nothing.

## Why it exists

The registered Redirection URIs are the only places the OpenID Provider will send an Authorization Code or an ID Token for this Client. A Client with none registered has nowhere its responses can safely go, and every later check of `redirect_uri` would have nothing to compare with.

## What non-compliance looks like

A registration endpoint accepts a request with no `redirect_uris` and issues a `client_id`. Whatever the Authorization Endpoint then does with that Client's `redirect_uri` parameter, it is not a comparison with a registered value.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` returns `invalid_redirect_uri` before anything else when `redirect_uris` has no element. `TestRegistrationWithoutRedirectURIsIsRefused` posts four requests to `/oidc/register`: one without the member, one with an empty array, one with `null` and one whose only element is an empty string. Each is answered 400 `invalid_redirect_uri` as a JSON object, and no Client is registered.

The captured passing exchange is `registration-with-redirect-uris`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris holding one https URL. The Client Registration Endpoint answers 201 Created and returns the redirect_uris as sent. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `registration-without-redirect-uris`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with a client_name and no redirect_uris. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing.
