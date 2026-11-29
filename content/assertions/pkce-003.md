---
id: pkce-003
name: code_challenge not included where other entities can extract it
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.4"]
assertion_text: >-
  The server MUST NOT include the "code_challenge" value in client requests
  in a form that other entities can extract.
summary: The authorization server must not put the code_challenge anywhere in what it sends back through the client where another party could read it; this server keeps it in its own store.
aliases:
  - code challenge in authorization code
  - stateless pkce code
  - pkce challenge disclosure
---
## What this requires

No: the authorization server must not expose the `code_challenge` in what it returns to the client in a form anyone else can read. RFC 7636 Section 4.4 lets a server carry the challenge inside the authorization code, since "Typically, the "code_challenge" and "code_challenge_method" values are stored in encrypted form in the "code" itself", but the code travels through the user agent to the client and then back to the token endpoint. Whatever is inside it passes through the same channel PKCE assumes an attacker can watch. So a server that packs the challenge into the code has to encrypt it, and a server that keeps the challenge on its own side has nothing to protect.

The phrase "in client requests" covers what the client will send onward: the code it presents in its token request.

## Why it exists

For `S256` a leaked challenge is only a hash, but the requirement is written for both methods, and Section 7.2 states the sharp case: "If the code challenge method is "plain" and the code challenge is to be returned inside authorization "code" to achieve a stateless server, it MUST be encrypted in such a manner that only the server can decrypt and extract it." Under `plain` the challenge is the verifier, so a readable challenge in the code hands an interceptor both things the token endpoint asks for.

## What non-compliance looks like

A stateless server that issues the code as an unencrypted or merely encoded structure, a base64 JSON object or a signed but unencrypted JWT with a `code_challenge` member, lets anyone who sees the redirect read the challenge out of the `code` parameter.

## How ProtocolSoup tests it

This server's code is 32 characters from a random source and carries no data. The challenge lives in the Mock IdP's record for that code. `TestCodeChallengeIsNotExposedInTheAuthorizationResponse` runs a PKCE authorization to its redirect and asserts that neither the redirect nor the decoded code contains the challenge as sent or in base64url, base64 or hex. It also asserts that two requests with the same challenge get different codes, so the code is not derived from the challenge, and that the server's own record does hold it.

There is no captured exchange for this row. The code reaches the client in the authorization response, which answers the End-User's sign-in, and a capture does not record the sign-in.
