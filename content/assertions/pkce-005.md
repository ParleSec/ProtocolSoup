---
id: pkce-005
name: Error description explains the unsupported transformation
protocols:
  - oauth2
use_cases:
  - pkce-protection
actors:
  - authorization-server
patterns:
  - pkce-bound
  - front-channel-redirect
problem_domains:
  - authorization
related_concepts:
  - pkce
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.4.1"]
assertion_text: >-
  The "error_description" or the response of "error_uri" SHOULD explain the
  nature of error, e.g., transform algorithm not supported.
summary: The invalid_request error for an unsupported code challenge transformation should say what is wrong; this server's error_description names S256 as the only supported method.
aliases:
  - pkce error description
  - code_challenge_method error text
  - transform algorithm not supported description
---
## What this requires

Yes: when the authorization endpoint refuses a code challenge transformation, the `error_description` it returns, or the page behind `error_uri`, should say what the problem is. `invalid_request` is the broadest code RFC 6749 has. Section 4.1.2.1 uses it for a request that "is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed." A client developer who receives it alone has to guess which of the request's parameters was at fault.

The level is SHOULD, and the content is the server's to choose. The RFC's own example, "transform algorithm not supported", is the minimum. A description that names the supported method is more useful, because it tells the developer what to send instead.

## Why it exists

PKCE errors are easy to misread. A client library that omits `code_challenge_method` has asked for `plain` without writing the word anywhere, and the refusal looks unprovoked unless the server explains the default. The same sentence appears in Section 4.4.1 for the other PKCE refusal, a missing `code_challenge` on a server that requires one, with "code challenge required" as its example.

## What non-compliance looks like

A bare `error=invalid_request` with no description, or a generic one such as "invalid request", leaves the developer comparing their request with the specification parameter by parameter.

## How ProtocolSoup tests it

This server has two descriptions. For a named method it does not support: `the requested code_challenge_method is not supported; this server supports S256 only (RFC 7636 Section 4.4.1)`. For a `code_challenge` with no method: `code_challenge_method is absent, which requests the plain transformation (RFC 7636 Section 4.3); this server supports S256 only`. Both stay inside the characters RFC 6749 allows in `error_description`.

`TestUnsupportedCodeChallengeMethodErrorExplainsItself` requests `plain`, no method and `S512`, and asserts that each `error_description` names `S256` and says what is supported, and that the one for the absent method mentions `plain`.

The requirement constrains an error response, so only a failing exchange is captured: `error-description-names-the-transformation` records both redirects and checks that each description names `S256`.
