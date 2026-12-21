---
id: oidc-079
name: Consent obtained before a Refresh Token for offline access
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
  The OP MUST always obtain consent to returning a Refresh Token that
  enables offline access to the requested resources.
summary: The OpenID Provider gets the End-User's consent before it returns a Refresh Token that gives offline access.
aliases:
  - offline_access
  - Refresh Token consent
  - offline access
---
## What this requires

Section 11: "The OP MUST always obtain consent to returning a Refresh Token that enables offline access to the requested resources."

`offline_access` asks for a Refresh Token that works when the End-User is not signed in. It is never granted as a side effect of signing in.

## Why it exists

Section 17.4: "Offline access enables access to Claims when the user is not present, posing greater privacy risk than the Claims transfer when the user is present." The End-User should know a Client will keep access after they close the page.

## What non-compliance looks like

An OpenID Provider issues a Refresh Token to every Client that includes `offline_access` in its scope. Applications keep reading profiles long after their users think they have left.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. `offline_access` stays in the granted scope only for a request with `prompt=consent`, which always shows the page that names the Client and the requested scopes. `TestOfflineAccessNeedsConsentOnARequestThatReturnsACode` runs four cases of `scope=openid offline_access`: without `prompt=consent` the granted scope is `openid`, with it the scope keeps `offline_access`, with a response type that returns no code the value is ignored, and with a hybrid response type that returns a code it is kept.

The captured passing exchange is `offline-access-with-consent`. The conformance client sends demo-app's Authentication Request with scope openid offline_access and prompt=consent, as the End-User's user agent. The sign-in page lists offline_access among the requested scopes. It signs in as a demo user, which is the End-User's consent, and redeems the Authorization Code. The Token Response carries a refresh_token and its scope includes offline_access. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it.
