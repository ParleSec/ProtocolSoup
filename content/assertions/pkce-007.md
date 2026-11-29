---
id: pkce-007
name: Token request continues as normal when the code_verifier matches
protocols:
  - oauth2
use_cases:
  - pkce-protection
actors:
  - authorization-server
patterns:
  - pkce-bound
  - back-channel
problem_domains:
  - authorization
related_concepts:
  - pkce
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.6"]
assertion_text: >-
  If the values are equal, the token endpoint MUST continue processing as
  normal (as defined by OAuth 2.0 [RFC6749]).
summary: When the transformed code_verifier equals the code_challenge, the token endpoint carries on exactly as RFC 6749 defines and issues the token response.
aliases:
  - pkce success
  - code_verifier matches
  - pkce token response
---
## What this requires

The token endpoint continues processing as normal, which means as RFC 6749 defines an authorization code exchange. PKCE adds one check to the token request and takes nothing away. After the verifier matches, the server still has to do everything Section 4.1.3 of RFC 6749 lists: authenticate a confidential client, confirm the code was issued to this client, confirm the `redirect_uri` is identical, and treat the code as used. Then it issues the Section 5.1 response.

"As normal" also means the response does not change shape. There is no PKCE member in a token response, and a client cannot tell from a successful response whether the server checked anything.

## Why it exists

RFC 7636 was written to be deployable on existing servers and clients. Section 5 depends on the response being untouched: "As the OAuth 2.0 [RFC6749] server responses are unchanged by this specification, client implementations of this specification do not need to know if the server has implemented this specification or not". A server that treated a matching verifier as sufficient on its own, and skipped the other checks, would turn an added protection into a bypass.

## What non-compliance looks like

Two failures are possible. A server may stop too early, issuing tokens on a verifier match without checking the client or the redirection URI, so that PKCE replaces the binding it was meant to reinforce. Or it may answer with something other than the standard response, such as a different status or an extra required step.

## How ProtocolSoup tests it

`TestS256CodeChallengeIsVerifiedAndTheTokenRequestContinues` redeems a code with its matching verifier and asserts the response is the ordinary one: status 200, `access_token`, `token_type` of `Bearer`, `expires_in`, the granted `scope`, `Cache-Control: no-store` and `Pragma: no-cache`. It then presents the same code again and expects 400 `invalid_grant`, which shows the single-use rule ran as part of the same processing.

The captured passing exchange is `processing-continues`: the RFC 7636 Appendix B challenge and verifier, answered with a token response. No failing exchange is captured for this row. The requirement says what happens when the values are equal, and the request that is refused, where they are not, belongs to PKCE-008.
