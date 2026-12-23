---
id: oidr-005
name: Native Clients register custom URI schemes or http loopback URLs
protocols:
  - oidc
use_cases:
  - mobile-app-login
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - public-client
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
  Native Clients MUST only register redirect_uris using custom URI schemes or
  loopback URLs using the http scheme; loopback URLs use localhost or the IP
  loopback literals 127.0.0.1 or [::1] as the hostname.
summary: A native Client registers a custom URI scheme built from a domain name it controls, or an http URL on localhost, 127.0.0.1 or [::1]. Nothing else registers.
aliases:
  - application_type native
  - private-use URI scheme
  - loopback redirect_uri
---
## What this requires

Section 2: "Native Clients MUST only register redirect_uris using custom URI schemes or loopback URLs using the http scheme; loopback URLs use localhost or the IP loopback literals 127.0.0.1 or [::1] as the hostname."

A native Client has two kinds of Redirection URI. One is an `http` URL whose host is `localhost`, `127.0.0.1` or `[::1]`. The other is a custom URI scheme the app has claimed on the device.

This OpenID Provider holds the custom scheme to RFC 8252. Section 7.1 has apps use "a URI scheme based on a domain name under their control, expressed in reverse order", such as `com.example.app`, and Section 8.4 says "At a minimum, any private-use URI scheme that doesn't contain a period character (".") SHOULD be rejected." So a scheme registers only when it has at least two labels separated by a period. Section 2 of the Registration specification allows the extra rule: "Authorization Servers MAY place additional constraints on Native Clients."

## Why it exists

The Redirection URI is where the Authorization Code goes, and for a native app nothing but the scheme or the loopback address ties it to the app. A scheme with no domain name in it can be claimed by any other app. The rule also keeps out schemes that are not an app's at all: no scheme a user agent runs or renders as a document, such as `javascript`, `data` or `file`, contains a period, so none of them can be registered as a place to send a response.

## What non-compliance looks like

A server treats every scheme other than `http` and `https` as a custom scheme. A registration with `application_type` `native` and a Redirection URI of `myapp:/callback`, or of a scheme the browser itself interprets, is accepted, and the server will later send that Client's Authentication Responses there.

## How ProtocolSoup tests it

`validateRedirectURI` in `registration_validate.go` accepts an `http` loopback URL for a native Client, refuses every other `http` or `https` URL, and passes any other scheme to `isPrivateUseScheme`, which wants two or more non-empty labels. `TestNativeClientRegistersOnlyPrivateUseSchemesOrLoopbackURLs` registers eight conforming values over HTTP, four reverse domain name schemes and four loopback URLs, and gets them back as sent. Seventeen others are answered 400 `invalid_redirect_uri`: a scheme without a period, one with an empty label, `javascript`, `data`, `vbscript`, `blob`, `file`, `about`, `view-source` and `intent` URIs, `https`, `http` on another host or another loopback address, and values with a fragment, white space or no scheme. A web Client is refused four such values too: a `javascript` URI, a `data` URI, a reverse domain name scheme and a scheme without a period.

The captured passing exchange is `native-client-with-private-use-scheme-and-loopback`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a native Client, with the redirect_uris values com.example.app:/oauth2redirect, http://127.0.0.1:49152/callback, http://[::1]:49152/callback and http://localhost:49152/callback. The Client Registration Endpoint answers 201 Created and returns the four values as sent. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There are three captured failing exchanges. In `native-client-with-https-redirect-uri`: The conformance client sends a Client Registration Request to the Client Registration Endpoint for a native Client, with the redirect_uris value https://app.example.com/callback. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing. In `native-client-scheme-without-a-period`: The conformance client sends a Client Registration Request to the Client Registration Endpoint for a native Client, with the redirect_uris value myapp:/callback, a custom URI scheme with no period in it. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing. In `native-client-with-javascript-scheme`: The conformance client sends a Client Registration Request to the Client Registration Endpoint for a native Client, with the redirect_uris value javascript:void(0), a scheme a user agent runs as script. The Client Registration Endpoint answers 400 invalid_redirect_uri and registers nothing.
