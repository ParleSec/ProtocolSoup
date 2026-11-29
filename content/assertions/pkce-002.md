---
id: pkce-002
name: code_challenge and its method associated with the authorization code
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.4"]
assertion_text: >-
  When the server issues the authorization code in the authorization
  response, it MUST associate the "code_challenge" and
  "code_challenge_method" values with the authorization code so it can be
  verified later.
summary: The server keeps the code_challenge and its method with the authorization code it issues, so the token endpoint can verify the code_verifier later.
aliases:
  - code challenge binding
  - pkce code association
  - code_challenge stored with code
---
## What this requires

When a PKCE authorization request succeeds, the server must keep that request's `code_challenge` and `code_challenge_method` with the authorization code it issues. The two requests of the flow arrive separately, the first through the browser and the second directly from the client, and the code is the only thing that connects them. Whatever the server needs at the token endpoint has to travel with the code or be stored under it.

RFC 7636 leaves the mechanism open. Section 4.4: "The exact method that the server uses to associate the "code_challenge" with the issued "code" is out of scope for this specification." The association has to be per code. A challenge remembered per client or per session would let one authorization's verifier redeem another authorization's code.

## Why it exists

The token endpoint check in Section 4.6 compares the received verifier "with the previously associated "code_challenge"". Without the association there is nothing to compare with, and a server that cannot verify has two options, both wrong: refuse every PKCE client, or issue tokens for any verifier.

## What non-compliance looks like

The dangerous form is silent. The server accepts `code_challenge` at the authorization endpoint, drops it, and then redeems the code whether or not a `code_verifier` is sent. Clients believe they are protected and an intercepted code works as it would without PKCE.

Here, a code issued for a request with a `code_challenge` cannot be redeemed without the verifier. `/oauth2/token` answers 400 `invalid_grant` with the `error_description` `code_verifier is required for PKCE validation`, and the code stays unredeemed.

## How ProtocolSoup tests it

The Mock IdP stores each code as a record that holds the challenge and method next to the client, redirect URI and scope. `TestCodeChallengeIsAssociatedWithTheAuthorizationCode` obtains two codes over HTTP, one with a challenge and one without, and reads both records: the first holds the Appendix B challenge and `S256`, the second holds none. It then shows the association is with the code and not the client: the bound code is refused without a verifier and redeemed with it, and the unbound code issued to the same client is redeemed with no verifier.

The captured passing exchange is `challenge-verified-at-the-token-endpoint`. The failing one, `bound-code-without-a-code-verifier`, presents a bound code with no `code_verifier`.
