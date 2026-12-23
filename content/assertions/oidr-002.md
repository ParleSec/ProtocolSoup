---
id: oidr-002
name: redirect_uri exactly matches a registered redirect_uris value
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  One of these registered Redirection URI values MUST exactly match the
  redirect_uri parameter value used in each Authorization Request, with the
  matching performed as described in Section 6.2.1 of [RFC3986] (Simple String
  Comparison).
summary: The redirect_uri of an Authorization Request has to be, character for character, one of the values the Client registered.
aliases:
  - redirect_uris
  - exact redirect_uri match
  - Simple String Comparison
---
## What this requires

Section 2: "One of these registered Redirection URI values MUST exactly match the redirect_uri parameter value used in each Authorization Request, with the matching performed as described in Section 6.2.1 of [RFC3986] (Simple String Comparison)."

The comparison is of two strings. A trailing slash, a host in another case, an explicit default port, a percent-encoded letter or an added query parameter each make a different string, so none of them matches a registered value.

A registered value is therefore kept exactly as the Client sent it. This OpenID Provider does not trim or rewrite a `redirect_uris` element, and it refuses one that contains white space, since that string could never be sent as a `redirect_uri`.

## Why it exists

Any looser comparison gives an attacker room. If the server matches by prefix, by host, or after normalising, a URI the Client never registered can receive its Authorization Code.

## What non-compliance looks like

An Authorization Endpoint accepts `https://client.example.org/callback/` for a Client that registered `https://client.example.org/callback`, or accepts any path under the registered host. The response then goes to a URI the Client did not list.

## How ProtocolSoup tests it

`NormalizeRedirectURI` in the Mock IdP's `provider.go`, which `handleAuthorize` calls, compares the `redirect_uri` parameter with each registered value using `==`. `validateRedirectURI` in `registration_validate.go` checks each value as it was sent, and `applyRegistrationMetadata` in `registration.go` stores it unchanged. `TestAuthorizationRequestRedirectURIMustExactlyMatchARegisteredValue` registers a Client with two Redirection URIs, one with a query. A request with either value gets the sign-in page. Twelve near misses, among them a trailing slash, an upper-case host, port 443, `%61` for `a`, a query with its name and value swapped and a leading space, are each answered 400 with no redirect.

The captured passing exchange is `redirect-uri-is-the-registered-value`. The conformance client registers a Client with the redirect_uris value https://client.example.org/callback, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with the same string as redirect_uri. The OpenID Provider answers with its sign-in page, so the request was accepted. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `redirect-uri-with-a-trailing-slash`. The conformance client registers a Client with the redirect_uris value https://client.example.org/callback, then sends that Client's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with the redirect_uri https://client.example.org/callback/, the registered value with a slash added. The OpenID Provider answers 400 with an error page and sends nothing to that URI. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded.
