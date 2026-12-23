---
id: oidr-006
name: Every registered redirect_uri is verified against application_type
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
    sections: ["2"]
assertion_text: >-
  The Authorization Server MUST verify that all the registered redirect_uris
  conform to these constraints.
summary: The OpenID Provider checks every element of redirect_uris against the rules for the Client's application_type, on registration and on update.
aliases:
  - redirect_uris
  - application_type
  - invalid_redirect_uri
---
## What this requires

Section 2: "The Authorization Server MUST verify that all the registered redirect_uris conform to these constraints."

The constraints are the ones the two sentences before it set for web and native Clients. The duty to check them is the server's, and it covers all the values: one element that does not conform refuses the whole request, wherever it stands in the array.

A registration update replaces `redirect_uris`, so the new values are checked the same way before any of them is stored.

## Why it exists

The specification gives the reason itself: "This prevents sharing a Client ID across different types of Clients." A check of only the first value, or only at first registration, lets a Client add a Redirection URI of the other kind later.

## What non-compliance looks like

A server validates the first element of `redirect_uris` and stores the rest, or validates on POST and not on PUT. A web Client ends up with an `http` Redirection URI it could never have registered directly.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` runs `validateRedirectURI` on every element, and both `handleRegister` and `handleUpdateRegisterClient` call it before they store anything. `TestEveryRegisteredRedirectURIIsVerifiedOnRegistrationAndUpdate` posts seven arrays that hold one bad value among good ones, first, in the middle or last: a plain `http` URL, a fragment, white space, a relative reference, a `javascript` URI and a malformed escape. Each is answered 400 `invalid_redirect_uri` and nothing is registered. It then registers two good values and sends an update that swaps one for an `http` URL. The update is refused and the stored values are unchanged.

The captured passing exchange is `every-redirect-uri-conforms`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a web Client that uses the Implicit Flow, with two https redirect_uris values. The Client Registration Endpoint answers 201 Created and returns both values. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `one-redirect-uri-does-not-conform`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a web Client that uses the Implicit Flow, with two redirect_uris values: an https URL, then http://client.example.org/other. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing.
