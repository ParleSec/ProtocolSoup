---
id: haip-vp-003
name: redirect_uri in the Response Endpoint's answer to a HAIP response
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
    sections: ["8.2"]
assertion_text: >-
  Verifiers MUST include redirect_uri in the HTTP response to the Wallet's
  HTTP POST to the response_uri, as defined in Section 8.2 of [OIDF.OID4VP].
summary: Under the HAIP profile the verifier's Response Endpoint answers every processed Authorization Response with a redirect_uri.
aliases:
  - haip same-device flow
  - haip redirect_uri
  - response endpoint redirect
---
## What this requires

OpenID4VP 1.0 Section 8.2 makes `redirect_uri` an OPTIONAL member of the Response Endpoint's answer. HAIP 1.0 Section 5.1 removes the choice for the same-device flow: "Verifiers MUST include redirect_uri in the HTTP response to the Wallet's HTTP POST to the response_uri, as defined in Section 8.2 of [OIDF.OID4VP]."

The rule sits under this sentence: "Verifiers and Wallets MUST support the "same-device" flow. Verifiers are RECOMMENDED to use only the "same-device" flow unless the Verifier does not rely on session binding for phishing resistance, e.g. in a proximity scenario." The two rules that follow it complete the mechanism: "Wallets MUST follow the redirect to redirect_uri", and the Verifier rejects a presentation whose redirect does not come back to the session that started the request.

## Why it exists

HAIP points to its source: "Implementation considerations can be found in Section 13.3 of [OIDF.OID4VP] and security considerations in Section 14.2 of [OIDF.OID4VP]." Section 14.2 of OpenID4VP explains that `direct_post` alone gives the Verifier nothing to tell which device concluded the transaction: "When using the Response Mode direct_post without the further protection provided by the redirect URI, there is no session context for the Verifier to detect session fixation attempts." The redirect is how the Verifier gets that session context, so a high-assurance profile requires it.

## What non-compliance looks like

A HAIP Verifier answers the Wallet's POST with an empty JSON object and lets its frontend poll for the result. A HAIP Verifier returns `redirect_uri` only for presentations it accepted, so a Wallet cannot rely on being sent back. A HAIP Verifier returns a `redirect_uri` without the random value Section 8.2 requires in it.

## How ProtocolSoup tests it

`returnsRedirectURI` (`backend/internal/protocols/oid4vp/plugin.go`) is true for a request created with `profile: "haip"` that was invoked by redirect, and `handleWalletResponse` then adds `redirect_uri` to its 200 `application/json` answer, whatever the policy decision on the presentation. The same-device flow is the one flow the verifier offers under the HAIP profile. A HAIP request over the W3C Digital Credentials API has no Response Endpoint POST from a Wallet, and a request outside the profile is answered with an empty object. The step is the Looking Glass event "OID4VP redirect_uri Returned", which cites HAIP 1.0 Section 5.1 and names the endpoint of the redirect without its Response Code.

`TestResponseEndpointRedirectURICarriesFreshResponseCode` presents an mDL in an encrypted response to two HAIP requests and asserts that each answer is 200 `application/json` with an absolute `redirect_uri`. It presents the same mDL to a request outside the profile and asserts an empty JSON object.

The captured passing exchange is the conformance client presenting an SD-JWT VC in an encrypted `direct_post.jwt` response to a HAIP request and receiving `redirect_uri` in the answer. There is no failing exchange: the verifier adds the member itself, and nothing a Wallet sends can remove it.
