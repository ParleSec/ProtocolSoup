---
id: oidc-070
name: Request Object alg is the registered request_object_signing_alg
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
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["6.3.2"]
assertion_text: >-
  To perform Signature Validation, the alg Header Parameter in the JOSE
  Header MUST match the value of the request_object_signing_alg set during
  Client Registration [OpenID.Registration] or a value that was
  pre-registered by other means.
summary: The alg of a Request Object has to be the request_object_signing_alg the Client registered.
aliases:
  - request_object_signing_alg
  - Request Object alg
  - alg none Request Object
---
## What this requires

Section 6.3.2: "To perform Signature Validation, the alg Header Parameter in the JOSE Header MUST match the value of the request_object_signing_alg set during Client Registration [OpenID.Registration] or a value that was pre-registered by other means."

The Client fixes the algorithm when it registers. A Request Object that arrives with any other `alg`, `none` included, is not validated against a different rule. It is refused.

## Why it exists

If the header of the object chose the algorithm, an attacker would choose `none`. Pinning it at registration means a Client that registered for RS256 can never be impersonated with an unsigned object.

## What non-compliance looks like

An OpenID Provider verifies whatever `alg` the Request Object declares. An attacker strips the signature, sets `alg` to `none`, and changes the `redirect_uri` inside the object.

## How ProtocolSoup tests it

Request Objects are validated in `request_uri.go`. The `alg` of the object is compared with the Client's registered `request_object_signing_alg`, and an unsigned object is accepted only from a Client registered for `none`. `TestUnsignedRequestObjectIsAcceptedOnlyFromAClientRegisteredForNone` passes an unsigned Request Object for a Client registered with `request_object_signing_alg` `none`, which is accepted, and for Clients registered for a signature or for nothing, which are refused. It also refuses `alg` `none` with a signature attached.

There is no captured exchange. A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
