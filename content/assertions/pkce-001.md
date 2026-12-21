---
id: pkce-001
name: S256 is Mandatory To Implement on the server
protocols:
  - oauth2
use_cases:
  - pkce-protection
  - single-page-app-login
  - mobile-app-login
actors:
  - authorization-server
  - public-client
patterns:
  - pkce-bound
  - front-channel-redirect
problem_domains:
  - authorization
related_concepts:
  - pkce
normative_level: MUST
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.2"]
assertion_text: >-
  If the client is capable of using "S256", it MUST use "S256", as "S256" is
  Mandatory To Implement (MTI) on the server.
summary: An authorization server that supports PKCE has to support the S256 code challenge method; this one supports S256 and nothing else.
aliases:
  - s256 mandatory to implement
  - pkce code challenge method
  - pkce plain vs s256
---
## What this requires

An authorization server that supports PKCE must support the `S256` code challenge method: RFC 7636 Section 4.2 calls it "Mandatory To Implement (MTI) on the server". The sentence is written from the client's side, and its MUST binds the client, but the reason it gives is a fact about the server. A client can only be told to use `S256` whenever it can if every PKCE server is certain to accept it.

`S256` means the client sends `code_challenge` as the base64url encoding of the SHA-256 hash of its `code_verifier`, with `code_challenge_method=S256`. Section 4.6 gives the check the server runs later: "BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) == code_challenge".

The other method RFC 7636 defines, `plain`, is optional for a server. A server may support `S256` alone, and this one does.

## Why it exists

With `plain` the challenge is the verifier. Section 7.2 says what that costs: "Since the code challenge is the same as the code verifier in this case, the "plain" method does not protect against the eavesdropping of the initial request." Making `S256` mandatory on the server removes the client's only honest reason to fall back, and Section 7.2 can then say "Clients MUST NOT downgrade to "plain" after trying the "S256" method."

## What non-compliance looks like

A server that implements only `plain`, or that ignores `code_challenge_method` and compares the two values directly, accepts a `code_verifier` an attacker read out of the authorization request. A server that rejects `S256` pushes every client onto the weaker method.

At `/oauth2/authorize` the opposite request is the one refused. `code_challenge_method=plain` is answered with a redirect to the `redirect_uri` carrying `error=invalid_request` and the `error_description` `the requested code_challenge_method is not supported; this server supports S256 only (RFC 7636 Section 4.4.1)`.

## How ProtocolSoup tests it

`TestS256CodeChallengeIsVerifiedAndTheTokenRequestContinues` first checks that the RFC 7636 Appendix B verifier and challenge are an `S256` pair, then sends that challenge to `/oauth2/authorize`, signs in, and redeems the code at `/oauth2/token` with the verifier. The token endpoint answers 200 with a token response. `TestPKCEVerifiesS256AndNothingElse` asserts that the verification function accepts the Appendix B pair under `S256` and refuses `plain` and an absent method.

The hosted wallet is a client the MUST binds. `TestPKCES256ChallengeGeneration` asserts that it derives an `S256` challenge whether the authorization server's metadata lists `S256`, lists it beside `plain`, or lists no method, and that it refuses to build an authorization request when `code_challenge_methods_supported` lists `plain` alone.

The captured passing exchange, `s256-supported`, is the same Appendix B flow against the deployed server. The failing one, `plain-not-supported`, sends the challenge with `plain` and with no method and records both `invalid_request` redirects.
