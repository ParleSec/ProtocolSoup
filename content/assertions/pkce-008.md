---
id: pkce-008
name: invalid_grant when the code_verifier does not match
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
    sections: ["4.6"]
assertion_text: >-
  If the values are not equal, an error response indicating "invalid_grant"
  as described in Section 5.2 of [RFC6749] MUST be returned.
summary: A code_verifier that does not transform to the stored code_challenge is answered with an RFC 6749 Section 5.2 error response whose error is invalid_grant.
aliases:
  - pkce invalid_grant
  - code_verifier mismatch
  - wrong code verifier
---
## What this requires

The token endpoint returns `invalid_grant`, in the error response RFC 6749 Section 5.2 defines: HTTP 400, a JSON body with an `error` member, and no tokens. The comparison is the one in RFC 7636 Section 4.6. For `S256` the server computes "BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))" and compares the result with the challenge stored for the code.

The error code is fixed by the RFC, and it fits. RFC 6749 defines `invalid_grant` for a grant that "is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client." A code presented without proof of the verifier is a grant the presenter cannot show is theirs.

## Why it exists

This refusal is the whole of PKCE's protection. Section 1 describes the attack: "the attacker intercepts the authorization code returned from the authorization endpoint", and "Once the attacker has gained access to the authorization code, it can use it to obtain the access token." The attacker has the code but not the verifier, which never left the legitimate client. If a wrong or missing verifier is not refused, the interception succeeds.

## What non-compliance looks like

A server that logs the mismatch and issues tokens anyway, or that only checks the verifier when one is sent, protects nobody. Returning `invalid_request` or `invalid_client` instead is a smaller fault that still breaks clients, which treat those codes as a bug in their own request and not as a rejected grant.

At `/oauth2/token` a verifier that does not match is answered 400 with `error` `invalid_grant` and the `error_description` `code_verifier does not match code_challenge (RFC 7636 Section 4.6)`. A verifier shorter than 43 characters or with a character outside the unreserved set is refused with the same code. The refusal does not use the code up, so the legitimate client can still redeem it.

## How ProtocolSoup tests it

`TestCodeVerifierMismatchIsInvalidGrant` obtains a code bound to the Appendix B challenge and presents four wrong verifiers: an unrelated 43-character value, the right one with its last character changed, the right one with a character added, and the right one in upper case. Each must be 400 `invalid_grant` with a JSON body, `Cache-Control: no-store` and no `access_token`. The real verifier then succeeds.

The captured passing exchange is `matching-code-verifier`. The failing one, `code-verifier-that-does-not-match`, sends two wrong verifiers for a live code.
