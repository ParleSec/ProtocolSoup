---
id: oidc-032
name: Authorization decision obtained before information is released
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.4"]
assertion_text: >-
  Once the End-User is authenticated, the Authorization Server MUST obtain
  an authorization decision before releasing information to the Relying
  Party.
summary: After the End-User is authenticated, the OpenID Provider gets an authorization decision before it releases anything to the Relying Party.
aliases:
  - authorization decision
  - End-User consent
  - access_denied
---
## What this requires

Section 3.1.2.4: "Once the End-User is authenticated, the Authorization Server MUST obtain an authorization decision before releasing information to the Relying Party."

The decision may come from a consent dialogue or from conditions established some other way. Either way the End-User, or a policy they are subject to, decides. The Client does not.

## Why it exists

Signing in proves who the End-User is. It does not say they agree to tell this Client. Section 17.1 gives the reason the second question matters: "The UserInfo Response typically contains Personally Identifiable Information (PII)."

## What non-compliance looks like

An OpenID Provider issues a code to any registered Client as soon as the password is correct. An End-User lured to a malicious Client's sign-in link hands over their profile with no chance to refuse.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The sign-in page names the Client and the requested scopes. Sign In is the End-User's approval. Cancel, a form of its own on the page, is the refusal and returns `access_denied` to the Client. `TestLoginCancelReturnsAccessDenied` opens a request, finds the Cancel control on the sign-in page in a form of its own, posts it, and gets a 302 to the `redirect_uri` with `access_denied` and the request's `state`. `TestPromptConsentIsNotCompletedFromASessionAlone` sends `prompt=consent` from a session that would satisfy the request on its own, and gets the sign-in page that names the requested scopes.

The captured failing exchange is `end-user-cancels`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent and receives the sign-in page, which names the Client and the requested scopes. As the End-User it chooses Cancel, which posts the form with user_action=cancel and no credentials. The OpenID Provider releases nothing: it answers with a 302 redirect to the Client's redirect_uri that carries access_denied and the state of the request. There is no passing exchange. On this OpenID Provider the End-User's approval is the sign-in itself, on the page that names the Client and the requested scopes. A capture does not record the sign-in.
