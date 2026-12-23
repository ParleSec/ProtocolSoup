---
id: oidr-024
name: Registration requests without an Access Token are accepted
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["3"]
assertion_text: >-
  To support open Dynamic Registration, the Client Registration Endpoint
  SHOULD accept registration requests without OAuth 2.0 Access Tokens.
summary: "Registration at this OpenID Provider is open: a Client Registration Request needs no Initial Access Token."
aliases:
  - open Dynamic Registration
  - Initial Access Token
  - Client Registration Request
---
## What this requires

Section 3: "To support open Dynamic Registration, the Client Registration Endpoint SHOULD accept registration requests without OAuth 2.0 Access Tokens."

Open registration means any Client can register itself with no prior arrangement. This OpenID Provider asks for no Initial Access Token at `/oidc/register`.

The specification lets an open endpoint protect itself: "These requests MAY be rate-limited or otherwise limited to prevent a denial-of-service attack on the Client Registration Endpoint." This one admits a set number of requests from one source in a time window, keeps a set number of registered Clients, and gives each registration a lifetime.

## Why it exists

Dynamic registration exists so that a Relying Party can start using a provider it has just discovered. If every provider wanted a token obtained out of band first, discovery would lead nowhere.

## What non-compliance looks like

A server advertises a `registration_endpoint` in its configuration and answers every request that has no `Authorization` header with 401.

## How ProtocolSoup tests it

`handleRegister` in `registration.go` reads no `Authorization` header. `TestRegistrationRequestWithoutAnAccessTokenIsAccepted` posts a registration with no such header and gets 201, and the Client is registered.

The captured passing exchange is `registration-without-an-access-token`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with no Authorization header. The Client Registration Endpoint answers 201 Created and registers the Client. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
