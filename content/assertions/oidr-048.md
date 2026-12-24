---
id: oidr-048
name: logo_uri and policy_uri share a host with the redirect_uris
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - federation
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["9.1"]
assertion_text: >-
  The Authorization Server SHOULD check to see if the logo_uri and policy_uri
  have the same host as the hosts defined in the array of redirect_uris.
summary: A registration whose logo_uri or policy_uri is on a host none of its redirect_uris uses is refused with invalid_client_metadata.
aliases:
  - logo_uri
  - policy_uri
  - impersonation
---
## What this requires

Section 9.1: "The Authorization Server SHOULD check to see if the logo_uri and policy_uri have the same host as the hosts defined in the array of redirect_uris."

The check compares hosts: the host of `logo_uri`, and of `policy_uri`, has to be the host of one of the Client's Redirection URIs. The specification asks for the check and leaves the consequence open. This OpenID Provider refuses a registration that fails it.

Hosts are compared without regard to case or port, and a subdomain is a different host. A native Client's custom URI scheme has no host, so the domain name the scheme is built from is used: `com.example.app` stands for `app.example.com`. A native Client that registers only loopback Redirection URIs has only the loopback name as a host, so a logo or policy URL on any other host is refused.

## Why it exists

Both URLs are shown to the End-User on the sign-in page of an open registration endpoint. Section 9.1 names the risks: "A rogue RP might use the logo for the legitimate RP, which it is trying to impersonate", and "A rogue Client could specify a registration request with a reference to a drive-by download in the policy_uri."

## What non-compliance looks like

A server shows any `https` image a Client registers. A Client whose Redirection URI is on its own domain signs users in under a well-known brand's logo, served from that brand's site.

## How ProtocolSoup tests it

`validateDisplayedURIHosts` in `registration_validate.go` collects the hosts of the Redirection URIs and returns `invalid_client_metadata` when `logo_uri` or `policy_uri` is on another. `TestLogoAndPolicyURIMustShareAHostWithARedirectURI` posts twelve registrations. Five register: both URLs on the Redirection URI host, each on the host of a different Redirection URI, a logo host in another case than a Redirection URI that carries a port, a native Client with the domain of its scheme, and a Client with neither URL. Seven are refused: a logo or policy on another host, on a subdomain, on the parent domain, a URL with the Redirection URI host as userinfo, a native Client naming another domain, and a native Client with only a loopback Redirection URI. An update that moves the logo to another host is refused too.

The captured passing exchange is `logo-and-policy-on-the-redirect-uri-host`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with a logo_uri and a policy_uri on client.example.org, the host of its redirect_uris value. The Client Registration Endpoint answers 201 Created and returns both. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `logo-on-another-host`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with redirect_uris on client.example.org and the logo_uri https://brand.example.com/logo.png. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
