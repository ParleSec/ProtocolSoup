---
id: oidc-034
name: No redirect to an invalid Redirection URI
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
related_concepts:
  - id-token
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.6"]
assertion_text: >-
  If the Redirection URI is invalid, the Authorization Server MUST NOT
  redirect the User Agent to the invalid Redirection URI.
summary: When the redirect_uri of a request is not valid, the OpenID Provider shows the error itself and does not send the user agent there.
aliases:
  - invalid Redirection URI
  - no redirect on error
  - open redirector
---
## What this requires

Section 3.1.2.6: "If the Redirection URI is invalid, the Authorization Server MUST NOT redirect the User Agent to the invalid Redirection URI."

Every other error goes back to the Client. This one cannot, because the address it would go to is the thing that failed the check. The same holds when the Client is unknown, since then no Redirection URI is registered at all.

## Why it exists

A server that redirects to an address it has just found to be unregistered is an open redirector: an attacker builds a link to a trusted sign-in host that lands the victim on the attacker's page, with the error parameters as decoration.

## What non-compliance looks like

An OpenID Provider reports a bad `redirect_uri` by redirecting to it with `error=invalid_request`. Phishing mail links to the provider's own domain and the browser ends up on the attacker's site.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. A request whose `client_id` is unknown or whose `redirect_uri` is not registered for the Client is answered 400 with an error page and no `Location` header. `TestAuthorizeUnregisteredRedirectURIIsNotRedirected` sends a request whose `redirect_uri` is not one the Client registered and gets 400 with no `Location` header. `TestAuthorizeUnknownClientIsNotRedirected` sends a request with a `client_id` that is not registered and gets 400 with no `Location` header.

There are two captured failing exchanges. In `redirect-uri-not-registered`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a redirect_uri that is the registered value with a path segment added. The OpenID Provider answers 400 with an error page and sends nothing to that URI. In `unknown-client`: The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a client_id no Client is registered under. The OpenID Provider answers 400 with an error page and no redirect. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
