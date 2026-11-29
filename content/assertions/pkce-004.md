---
id: pkce-004
name: invalid_request for an unsupported code challenge transformation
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7636
    sections: ["4.4.1"]
assertion_text: >-
  If the server supporting PKCE does not support the requested
  transformation, the authorization endpoint MUST return the authorization
  error response with "error" value set to "invalid_request".
summary: An authorization endpoint that does not support the requested code challenge transformation returns the authorization error response with error=invalid_request.
aliases:
  - unsupported code_challenge_method
  - pkce plain refused
  - transform algorithm not supported
---
## What this requires

The authorization endpoint returns the authorization error response with `error` set to `invalid_request`. It does so at the authorization request, before the user signs in, and it sends the error where RFC 6749 Section 4.1.2.1 puts every authorization code error: in the query component of the client's redirection URI, with `state` if the request carried one.

The request names a transformation in `code_challenge_method`. RFC 7636 Section 4.3 defines the parameter as "OPTIONAL, defaults to "plain" if not present in the request." A request with a `code_challenge` and no method is therefore a request for `plain`, and a server that supports only `S256` has to refuse it the same way it refuses an explicit `plain` or a method it has never heard of.

## Why it exists

The alternative is to accept the request and decide later. A server that issues a code for a transformation it cannot perform will fail at the token endpoint, after the user has authenticated, with an error that points at the wrong step. Refusing at the authorization endpoint tells the client which request was wrong while it can still build another.

## What non-compliance looks like

A server that quietly treats a missing method as `S256` hashes a verifier the client intended to send unhashed, and the flow fails at the token endpoint with `invalid_grant`. A server that treats an unknown method as `plain` has been downgraded by the request.

At `/oauth2/authorize`, a request with `code_challenge_method=plain` gets a 302 whose `Location` is the redirect URI with `error=invalid_request`, an `error_description`, `iss` and the request's `state`. With the method absent the description reads `code_challenge_method is absent, which requests the plain transformation (RFC 7636 Section 4.3); this server supports S256 only`.

## How ProtocolSoup tests it

`TestAuthorizationCodeRequestRefusesEveryPKCETransformationButS256` sends the same authorization request with `plain`, with no method and with `S512`. Each must be a 302 to the registered redirect URI with `error=invalid_request` and the original `state`. The same request with `S256` must reach the sign-in page.

The captured passing exchange, `s256-transformation`, is an `S256` request answered with the sign-in page. The failing one, `unsupported-transformation`, records the redirects for `plain` and for the absent method.
