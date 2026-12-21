---
id: oidc-090
name: prompt parameter is supported
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
  - step-up-authentication
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["15.1"]
assertion_text: >-
  OPs MUST support the prompt parameter, as defined in Section 3.1.2,
  including the specified user interface behaviors such as none and login.
summary: An OpenID Provider acts on the prompt parameter, with the behaviours OpenID Connect defines for none and login among them.
aliases:
  - prompt parameter
  - prompt none login consent select_account
  - mandatory to implement
---
## What this requires

Section 15.1: "OPs MUST support the prompt parameter, as defined in Section 3.1.2, including the specified user interface behaviors such as none and login."

Section 15.1 lists what every OpenID Provider implements. `prompt` is on the list with its behaviours: no page for `none`, reauthentication for `login`.

## Why it exists

Silent session checks and forced reauthentication are things a Relying Party builds features on. They work only if every OpenID Provider does the same thing with the same value, so the parameter is not left optional.

## What non-compliance looks like

An OpenID Provider accepts `prompt` and ignores it. Relying Parties get a sign-in page in their hidden frames and a silent pass where they asked for reauthentication.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. `none` never shows a page, and `login`, `consent` and `select_account` always show the sign-in page, whatever session exists. `TestPromptNoneNeverShowsAPage` sends `prompt=none` with and without a session. With one the response is a redirect that carries a code, without one it is a redirect that carries `login_required`, and neither response is a page. `TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser` gives the End-User a session and sends four requests from it. With a `max_age` the session satisfies, the request is completed with a code. With `prompt=login`, with `max_age=0`, and with a `max_age` shorter than the session's age, the sign-in page is shown again. `TestPromptConsentIsNotCompletedFromASessionAlone` sends `prompt=consent` from a session that would satisfy the request on its own, and gets the sign-in page that names the requested scopes. `TestPromptSelectAccountIsNotCompletedFromASessionAlone` sends `prompt=select_account` from a session that would satisfy the request on its own, and gets the sign-in page, where a different account can then sign in.

The captured passing exchange is `prompt-login`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=login. The OpenID Provider answers with its sign-in page, so the request was accepted. The conformance client holds no session at the OpenID Provider, so this exchange does not show an End-User who is already signed in being asked again. The Go test does. The captured failing exchange is `prompt-none-without-session`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=none and no session at the OpenID Provider. No page is shown. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries login_required and the state of the request in the query.
