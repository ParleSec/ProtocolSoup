---
id: oidr-016
name: Request Objects not signed with the registered alg are rejected
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
  - front-channel-redirect
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  All Request Objects from this Client MUST be rejected, if not signed with
  this algorithm.
summary: "A Client that registered request_object_signing_alg is held to it: a Request Object signed with any other algorithm, or not signed, is rejected."
aliases:
  - request_object_signing_alg
  - Request Object
  - request_uri
---
## What this requires

Section 2: "All Request Objects from this Client MUST be rejected, if not signed with this algorithm."

"This algorithm" is the Client's registered `request_object_signing_alg`. Once a Client has registered one, the OpenID Provider accepts no Request Object from it with another `alg`. The specification applies it to both ways of passing one: "This algorithm MUST be used both when the Request Object is passed by value (using the request parameter) and when it is passed by reference (using the request_uri parameter)."

This OpenID Provider takes Request Objects by reference only, and answers the `request` parameter with `request_not_supported`.

## Why it exists

Registering the algorithm is how a Client says its requests are always signed, and how. If the server still accepted an unsigned Request Object from that Client, anyone could write one.

## What non-compliance looks like

A Client registers `request_object_signing_alg` RS256. An attacker sends an Authentication Request for it with a `request_uri` that serves a Request Object whose header says `none`, and the server uses its parameters.

## How ProtocolSoup tests it

`verifyRequestObjectJWT` in `request_uri.go` compares the `alg` of the Request Object with the Client's registered value before it checks the signature. `TestUnsignedRequestObjectIsAcceptedOnlyFromAClientRegisteredForNone` gives it an unsigned Request Object: a Client registered for `none` has it accepted, and a Client registered for RS256 or for no algorithm has it refused. `TestRequestObjectSigningAlgRS256Registers` registers a Client for RS256 over HTTP and checks that its RS256 Request Object is accepted and its unsigned one is not.

There is no captured exchange. A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
