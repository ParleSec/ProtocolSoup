---
id: oidd-020
name: Configuration is retrieved with GET
protocols:
  - oidc
use_cases:
  - discovery
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - metadata-discovery
problem_domains:
  - discovery
normative_level: MUST
normative_anchors:
  - rfc: OIDC Discovery 1.0
    sections: ["4.1"]
assertion_text: >-
  An OpenID Provider's configuration information MUST be retrieved using
  an HTTP GET request at the previously specified path.
summary: The configuration is retrieved with GET. This OpenID Provider also answers HEAD, and any other method with 405.
aliases:
  - OpenID Provider Configuration Request
  - GET openid-configuration
  - 405 Method Not Allowed
---
## What this requires

Section 4.1: "An OpenID Provider's configuration information MUST be retrieved using an HTTP GET request at the previously specified path."

The sentence is addressed to the Relying Party. What ProtocolSoup shows is the other side: the document is served to GET, and a request with another method is refused.

## Why it exists

The document is a public, cacheable resource with nothing to submit. GET is the method caches and browsers treat that way.

## What non-compliance looks like

A Relying Party library posts to the configuration URL. At a server that answers POST with a page from some other handler, it parses the wrong thing.

## How ProtocolSoup tests it

The OpenID Provider publishes its configuration at `/.well-known/openid-configuration` of the Issuer. The route takes every method and hands it to the OpenID Provider, which serves GET and HEAD and answers the rest 405 with both methods in the `Allow` header. `TestProviderConfigurationIsPublishedOnlyAtTheIssuersLocation` requests the configuration at `/.well-known/openid-configuration` of the Issuer and gets it, gets 404 at the same path under `/oidc` and with `/oidc` appended, and gets 405 for a POST.

The captured passing exchange is `configuration-by-get`. The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends /.well-known/openid-configuration to the Issuer and sends a GET. The OpenID Provider answers the GET with the document. The captured failing exchange is `configuration-by-post`. The conformance client sends a POST to /.well-known/openid-configuration of the Issuer. The OpenID Provider answers 405 and serves no document.
