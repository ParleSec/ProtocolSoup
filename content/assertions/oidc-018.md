---
id: oidc-018
name: prompt=select_account prompts for an account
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.1"]
assertion_text: >-
  select_account The Authorization Server SHOULD prompt the End-User to
  select a user account.
summary: With prompt=select_account the OpenID Provider lets the End-User choose which account to continue with.
aliases:
  - prompt select_account
  - account selection
  - account chooser
---
## What this requires

Section 3.1.2.1: "select_account The Authorization Server SHOULD prompt the End-User to select a user account."

The request is not completed from the current session alone, because the point of the value is that the End-User may want a different account.

## Why it exists

People hold more than one account at an OpenID Provider. A Relying Party that offers a switch-account control needs a way to say so, or the End-User is signed straight back in to the account they were trying to leave.

## What non-compliance looks like

An OpenID Provider ignores `select_account` and completes the request from the session. The End-User cannot reach their second account without signing out of the provider first.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The sign-in page is where the End-User chooses the account, so a request with `prompt=select_account` always gets that page. `TestPromptSelectAccountIsNotCompletedFromASessionAlone` sends `prompt=select_account` from a session that would satisfy the request on its own, and gets the sign-in page, where a different account can then sign in.

The captured passing exchange is `prompt-select-account`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=select_account. The OpenID Provider answers with its sign-in page, so the request was accepted. The page is where the End-User chooses the account to sign in with. The conformance client holds no session at the OpenID Provider, so this exchange does not show an End-User who is already signed in being asked again. The Go test does. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
