---
id: oidc-071
name: Request Object that fails signature validation returns an error
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - front-channel-redirect
  - signed-assertion
problem_domains:
  - authentication
  - key-management
related_concepts:
  - jwt
  - jwks
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["6.3.2"]
assertion_text: >-
  The Authorization Server MUST return an error if signature validation
  fails.
summary: A signed Request Object whose signature does not validate against the Client's registered key is refused.
aliases:
  - Request Object signature
  - signature validation
  - invalid_request_object
---
## What this requires

Section 6.3.2: "The Authorization Server MUST return an error if signature validation fails."

The key is the one registered for that `client_id` and algorithm, from the Client's `jwks` or `jwks_uri`. A key the object itself supplies does not count.

## Why it exists

The signature is what proves the request came from the Client and was not altered on the way through the browser. An object that fails validation is, as far as the server can tell, written by someone else.

## What non-compliance looks like

An OpenID Provider logs a signature failure and falls back to the parameters inside the object anyway. Signing requests then protects nothing.

## How ProtocolSoup tests it

Request Objects are validated in `request_uri.go` against the keys the Client registered. A `jwks_uri` is fetched only through the resolver that refuses non-public destinations, and a Client with no usable key has no valid signed Request Object. `TestSignedRequestObjectIsVerifiedWithTheClientsRegisteredKey` passes Request Objects for a Client with registered keys: one signed with a registered key is accepted, and one signed with another key, one naming a `kid` the Client did not register, and one with no `kid` when two keys are registered are each refused.

There is no captured exchange. A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
