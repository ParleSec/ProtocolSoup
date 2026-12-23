---
id: oidc-080
name: offline_access ignored without prompt=consent
protocols:
  - oidc
use_cases:
  - token-refresh
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authorization
  - session-management
related_concepts:
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["11"]
assertion_text: >-
  Upon receipt of a scope parameter containing the offline_access value,
  the Authorization Server: [...] MUST ensure that the prompt parameter
  contains consent unless other conditions for processing the request
  permitting offline access to the requested resources are in place;
  unless one or both of these conditions are fulfilled, then it MUST
  ignore the offline_access request,
summary: An offline_access request without prompt=consent is ignored. The sign-in goes ahead and no offline Refresh Token is issued.
aliases:
  - offline_access without consent
  - prompt consent
  - scope ignored
---
## What this requires

Section 11: "Upon receipt of a scope parameter containing the offline_access value, the Authorization Server:" [...] "MUST ensure that the prompt parameter contains consent unless other conditions for processing the request permitting offline access to the requested resources are in place; unless one or both of these conditions are fulfilled, then it MUST ignore the offline_access request,"

Ignored means dropped from the scope, with no error. The other condition the specification allows, offline access permitted in some other way, is for deployments that have such an arrangement.

## Why it exists

`prompt=consent` is the Client's promise that the End-User will be asked. Dropping the scope value when the promise is missing keeps a careless or greedy Client from getting long-lived access through an ordinary sign-in.

## What non-compliance looks like

An OpenID Provider grants `offline_access` whenever it is requested. A Client adds the value to its default scope and every sign-in yields a Refresh Token nobody agreed to.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. Without `prompt=consent` it removes `offline_access` from the granted scope, and the Token Response reports the scope that was granted. `TestOfflineAccessNeedsConsentOnARequestThatReturnsACode` runs four cases of `scope=openid offline_access`: without `prompt=consent` the granted scope is `openid`, with it the scope keeps `offline_access`, with a response type that returns no code the value is ignored, and with a hybrid response type that returns a code it is kept.

The captured passing exchange is `offline-access-without-consent`. The conformance client sends demo-app's Authentication Request with scope openid offline_access and no prompt parameter, signs in as a demo user, and redeems the Authorization Code. The request is not refused, and the scope of the Token Response does not include offline_access. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
