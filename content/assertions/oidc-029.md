---
id: oidc-029
name: Unrecognized request parameters are ignored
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.2"]
assertion_text: >-
  As specified in OAuth 2.0 [RFC6749], Authorization Servers SHOULD ignore
  unrecognized request parameters.
summary: A request parameter the OpenID Provider does not recognize is ignored. It is not an error.
aliases:
  - unrecognized request parameters
  - unknown parameter
  - extension parameters
---
## What this requires

Section 3.1.2.2: "As specified in OAuth 2.0 [RFC6749], Authorization Servers SHOULD ignore unrecognized request parameters."

The request is processed as if the parameter were not there. The parameter also gains no meaning by being sent: a name the server uses internally is as unrecognized as any other when a Client supplies it.

## Why it exists

New specifications add request parameters. A Relying Party that supports one sends its parameters to every OpenID Provider, and the providers that do not know them carry on. This is how the protocol has been extended without breaking deployed servers.

## What non-compliance looks like

An OpenID Provider rejects any request with a parameter outside its list. A Relying Party library that added support for a newer extension can no longer sign anyone in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. It reads the parameters it knows and leaves the rest. The names it uses to carry a pushed request's state are set only by the server and are discarded when a Client sends them. `TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError` sends one Authentication Request for each of `display`, `ui_locales`, `claims_locales`, `acr_values` and a parameter no specification defines, and each is answered with the sign-in page. `TestClientSentInternalParametersAreIgnored` sends the parameters the server uses internally for a pushed request as if a Client had chosen them, and finds they have no effect on the request or on the code that is issued.

The captured passing exchange is `unrecognized-request-parameter`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with an added parameter named unrecognized_parameter that no specification defines. The OpenID Provider answers with its sign-in page, so the request was accepted. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
