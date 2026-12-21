---
id: oidc-061
name: Individual Claims request is null or a JSON object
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
  - authorization
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["5.5.1"]
assertion_text: >-
  The userinfo and id_token members of the claims request both are JSON
  objects with the names of the individual Claims being requested as the
  member names. The member values MUST be one of the following:
summary: Inside the claims parameter, each requested Claim is given as null or as a JSON object. This OpenID Provider refuses any other value.
aliases:
  - individual Claims request
  - claims parameter syntax
  - invalid_request
---
## What this requires

Section 5.5.1: "The userinfo and id_token members of the claims request both are JSON objects with the names of the individual Claims being requested as the member names. The member values MUST be one of the following:"

null asks for the Claim in the default way, as a Voluntary Claim. An object may carry `essential`, `value` or `values`. A string, a number, a boolean or an array is not a request. This OpenID Provider answers such a value with `invalid_request` at the Client's `redirect_uri`.

## Why it exists

The two forms are the whole grammar. A Client that writes a boolean where the object should be has a bug, and a server that guessed at its meaning would return a different set of Claims than the Client believes it asked for.

## What non-compliance looks like

An OpenID Provider reads a `true` value as essential and a string as a requested value. Clients come to depend on the guesses and break at every other provider.

## How ProtocolSoup tests it

The `claims` parameter is read at the Authorization Endpoint at `/oidc/authorize`, stored with the request, and applied when the ID Token and the UserInfo Response are built. A `claims` value that is not a JSON object, or a Claim whose request is neither null nor an object, is refused. `TestAuthorizationRejectsMalformedClaims` sends a `claims` parameter that is not JSON and gets a 302 with `invalid_request` and the request's `state`.

The captured passing exchange is `claims-request-null-and-object`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter whose id_token member requests auth_time with null and acr with a JSON object. The OpenID Provider answers with its sign-in page, so the request was accepted. The captured failing exchange is `claims-request-member-not-an-object`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with a claims parameter whose id_token member requests auth_time with the string yes, which is neither null nor a JSON object. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request in the query.
