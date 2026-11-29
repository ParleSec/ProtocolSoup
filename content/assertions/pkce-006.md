---
id: pkce-006
name: code_verifier verified with the method bound to the authorization code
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
    sections: ["4.5"]
assertion_text: >-
  That is the method that the token endpoint MUST use to verify the
  "code_verifier".
summary: The token endpoint verifies the code_verifier with the code_challenge_method that was bound to the authorization code when it was issued, never one chosen later.
aliases:
  - pkce method binding
  - code_verifier verification method
  - pkce downgrade at token endpoint
---
## What this requires

The token endpoint uses the method that was bound to the authorization code when the code was issued. RFC 7636 Section 4.5 states the binding in the sentence before the requirement: "The "code_challenge_method" is bound to the Authorization Code when the Authorization Code is issued." The method is part of what the user's authorization fixed, like the client and the redirection URI.

It follows that nothing in the token request can change it. The token request has no `code_challenge_method` parameter, and a server must not invent one, infer the method from the shape of the verifier, or try both comparisons and accept whichever passes.

## Why it exists

The two transformations give different answers for the same input. Under `plain`, Section 4.6 compares "code_verifier == code_challenge"; under `S256` it hashes the verifier first. An attacker who has seen an `S256` challenge in the authorization request holds exactly the value that passes the `plain` comparison. A token endpoint that could be talked into `plain` would accept the challenge as its own verifier, and the hash would protect nothing.

## What non-compliance looks like

The tell is a token request whose `code_verifier` equals the `code_challenge` succeeding for a code issued under `S256`. It also shows up as a server that reads `code_challenge_method` from the token request body.

Here that request is refused. `/oauth2/token` answers 400 `invalid_grant` with `code_verifier does not match code_challenge (RFC 7636 Section 4.6)`. A `code_challenge_method=plain` added to the token request changes nothing, because the endpoint ignores parameters it does not recognize.

## How ProtocolSoup tests it

The Mock IdP reads the method from the code's own record. `TestCodeVerifierIsVerifiedWithTheMethodBoundToTheCode` obtains a code bound to `S256`, presents the challenge itself as the verifier and expects `invalid_grant`, repeats that with `code_challenge_method=plain` in the token request and expects the same, and then redeems the code with the real verifier. `TestPKCEVerifiesS256AndNothingElse` covers the verification function directly.

The captured passing exchange is `verified-with-s256`. The failing one, `code-verifier-equal-to-the-code-challenge`, sends the challenge as the verifier.
