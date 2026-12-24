---
id: oidr-020
name: default_max_age bounds the age of the End-User's authentication
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - step-up-authentication
actors:
  - identity-provider
  - relying-party
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - session-management
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  default_max_age OPTIONAL. Default Maximum Authentication Age. Specifies that
  the End-User MUST be actively authenticated if the End-User was
  authenticated longer ago than the specified number of seconds. The max_age
  request parameter overrides this default value.
summary: "A Client's registered default_max_age works as max_age does on every request that carries none: an older sign-in is not reused."
aliases:
  - default_max_age
  - max_age
  - Maximum Authentication Age
---
## What this requires

Section 2: "default_max_age OPTIONAL. Default Maximum Authentication Age. Specifies that the End-User MUST be actively authenticated if the End-User was authenticated longer ago than the specified number of seconds. The max_age request parameter overrides this default value."

A Client that registers `default_max_age` has set a `max_age` for all its Authentication Requests. When the End-User's session at the OpenID Provider is older than that many seconds, the End-User signs in again. A `max_age` parameter on a request takes the place of the default for that request.

## Why it exists

Some Clients never want to act on an old sign-in, and should not have to remember to say so on every request. Registering the bound once makes it a property of the Client.

## What non-compliance looks like

A server stores `default_max_age` and returns it in the Client Registration Response, and then answers the Client's requests from a session of any age.

## How ProtocolSoup tests it

`handleAuthorize` in `userinfo.go` reads the Client's `default_max_age` when the request has no `max_age`. `TestDefaultMaxAgeBoundsTheSessionWhenTheRequestCarriesNoMaxAge` signs an End-User in and sends the Client's request with the session. With a default of 3600 seconds the request is answered with a code. With a default of 1 second, once the session is older than that, it is answered with the sign-in page. With `max_age=3600` on the request the same session is answered with a code again.

There is no captured exchange. The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential.
