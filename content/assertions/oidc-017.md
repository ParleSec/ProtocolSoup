---
id: oidc-017
name: prompt=consent prompts the End-User for consent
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
  consent The Authorization Server SHOULD prompt the End-User for consent
  before returning information to the Client.
summary: With prompt=consent the OpenID Provider asks the End-User for consent before it returns anything to the Client.
aliases:
  - prompt consent
  - consent prompt
  - End-User consent
---
## What this requires

Section 3.1.2.1: "consent The Authorization Server SHOULD prompt the End-User for consent before returning information to the Client."

The End-User sees which Client is asking and what for, and can refuse. A session, or consent given earlier, does not stand in for the prompt.

## Why it exists

Consent given once can go stale: the Client may now ask for more, or for offline access. Section 17.4 explains the concern for the latter: "Offline access enables access to Claims when the user is not present, posing greater privacy risk than the Claims transfer when the user is present." `prompt=consent` is how a Client makes sure the End-User is asked.

## What non-compliance looks like

An OpenID Provider completes a `prompt=consent` request silently from a session. A Refresh Token for offline access is issued without the End-User having seen the request.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The sign-in page is where the End-User consents: it names the Client and the requested scopes and has a Cancel control. A request with `prompt=consent` always gets that page. `TestPromptConsentIsNotCompletedFromASessionAlone` sends `prompt=consent` from a session that would satisfy the request on its own, and gets the sign-in page that names the requested scopes.

The captured passing exchange is `prompt-consent`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, with prompt=consent. The OpenID Provider answers with its sign-in page, so the request was accepted. The page names the Client and the requested scopes, and offers Cancel. The conformance client holds no session at the OpenID Provider, so this exchange does not show an End-User who is already signed in being asked again. The Go test does. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
