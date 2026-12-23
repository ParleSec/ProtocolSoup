---
id: oidr-021
name: require_auth_time makes auth_time required in the ID Token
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
problem_domains:
  - authentication
  - federation
related_concepts:
  - id-token
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  require_auth_time OPTIONAL. Boolean value specifying whether the auth_time
  Claim in the ID Token is REQUIRED. It is REQUIRED when the value is true.
summary: A Client that registered require_auth_time true gets auth_time in every ID Token. This OpenID Provider puts auth_time in every ID Token it issues.
aliases:
  - require_auth_time
  - auth_time
  - ID Token
---
## What this requires

Section 2: "require_auth_time OPTIONAL. Boolean value specifying whether the auth_time Claim in the ID Token is REQUIRED. It is REQUIRED when the value is true."

`auth_time` is the time the End-User last authenticated. A Client that registers `require_auth_time` `true` gets it in every ID Token, whether or not a request asks with `max_age` or the `claims` parameter.

This OpenID Provider includes `auth_time` in every ID Token it issues, for every Client, so the registered value changes nothing a Client can see. The Client Registration Response and the read response state `require_auth_time` when it is `true`. A registered `false`, the default, is left out.

## Why it exists

A Client that decides on the age of the authentication itself needs the time in the token every time, not only on the requests where it remembered to ask.

## What non-compliance looks like

A server registers `require_auth_time` `true` and issues the Client an ID Token with no `auth_time` unless the request carried `max_age`.

## How ProtocolSoup tests it

`CreateIDTokenWithOptions` in `crypto/jwt.go` sets `auth_time` from the time of the sign-in on every ID Token. `TestRequireAuthTimePutsAuthTimeInTheIDToken` registers a Client with `require_auth_time` `true`, reads `true` back, and runs two flows for it with no `max_age`. The ID Token from the Token Endpoint and the ID Token in the fragment of the Implicit Flow each carry a numeric `auth_time` that falls within the test's own sign-in.

The captured passing exchange is `id-token-carries-auth-time`. The conformance client registers a public Client with require_auth_time true, sends its Authentication Request to the Authorization Endpoint, as the End-User's user agent, with no max_age, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries a numeric auth_time. The sign-in between the two requests is not recorded. The Client is deleted afterwards at its Client Configuration Endpoint, which invalidates the tokens and is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
