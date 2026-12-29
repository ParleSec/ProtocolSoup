---
id: haip-vp-004
name: Presentation rejected unless redirected to the initiating session
protocols:
  - oid4vp
use_cases:
  - credential-presentation
actors:
  - verifier
  - wallet
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - verifiable-credentials
  - session-management
normative_level: MUST
normative_anchors:
  - rfc: HAIP 1.0
    sections: ["5.1"]
  - rfc: OpenID4VP 1.0
    sections: ["14.2"]
assertion_text: >-
  Verifiers MUST reject presentations if Wallets do not follow the redirect
  back or the redirect back arrives in a different user session to the one
  the request was initiated in.
summary: The verifier releases a HAIP presentation only to the session that created the request, and only after the wallet's redirect has reached it.
aliases:
  - haip session binding
  - redirect back
  - same-device session check
---
## What this requires

HAIP 1.0 Section 5.1 ends its same-device rules with this one: "Verifiers MUST reject presentations if Wallets do not follow the redirect back or the redirect back arrives in a different user session to the one the request was initiated in."

There are two cases. In the first the Wallet posts the Authorization Response and the user agent never opens the `redirect_uri`. In the second the user agent opens it, but in a browser session that did not start the request. In both the presentation is valid and the Verifier still must not use it.

## Why it exists

HAIP refers to "security considerations in Section 14.2 of [OIDF.OID4VP]". That section describes an attacker who starts a request in their own session and relays it to a victim. The victim's Wallet presents, and the redirect comes back on the victim's device, where the attacker's session does not exist. A Verifier that used the presentation anyway would log the attacker in with the victim's credential. A Verifier that requires the redirect to arrive in the session that started the request has nothing to give the attacker.

## What non-compliance looks like

A HAIP Verifier returns a `redirect_uri` and shows the result to the session that started the request as soon as the Wallet has posted, without waiting for the redirect. A Verifier accepts the Response Code from any session and shows the result there, so the session that receives the redirect is treated as the one that started the request. A Verifier ties the result to a cookie that the redirect target does not check.

## How ProtocolSoup tests it

Two values have to meet. The session that initiated the request holds its `transaction_id`, which the verifier returned at creation and which is in nothing the Wallet is sent. The redirect back delivers the Response Code. `handleVerificationResult` (`backend/internal/protocols/oid4vp/handlers.go`) releases a HAIP presentation only to a `POST /oid4vp/result` that carries both. If the redirect is not followed, no Response Code is delivered: the answer is 200 with the status `awaiting_redirect` and no result, and Looking Glass shows "OID4VP Result Withheld Until Redirect". If the redirect arrives in another session, that session has no `transaction_id` for the request. A Response Code sent alone is answered 400, and one sent with another request's `transaction_id` is answered 403 `access_denied`. The presentation is released to no one, and it stops being readable when the request session expires.

In Looking Glass the redirect lands on `/callback`, which hands the Response Code to Looking Glass tabs of the same origin in the same browser. A redirect that arrives in another browser reaches no tab that holds the `transaction_id`.

`TestRedirectBackOutsideTheInitiatingSessionReleasesNoPresentation` presents an mDL to a HAIP request and covers the three cases above, then asserts that the initiating session's `transaction_id` with the Response Code reads the completed result of an allowed presentation.

The captured passing exchange is the conformance client creating a HAIP request, presenting an SD-JWT VC, and reading the result with its `transaction_id` and the Response Code. The first failing exchange leaves the Response Code out and is answered `awaiting_redirect`. The second creates two requests, as two sessions, and sends the Response Code of the first with the `transaction_id` of the second. The verifier answers 403 `access_denied`.
