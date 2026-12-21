---
id: atjwt-033
name: Validation failures answered with invalid_token
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - resource-server
  - authorization-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  The resource server MUST handle errors as described in Section 3.1 of
  [RFC6750]. In particular, in case of any failure in the validation
  checks listed above, the authorization server response MUST include the
  error code "invalid_token".
summary: A resource server reports a token that fails validation with the invalid_token error code of RFC 6750.
aliases:
  - invalid_token
  - WWW-Authenticate Bearer error
  - RFC 6750 error response
---
## What this requires

Section 4: "The resource server MUST handle errors as described in Section 3.1 of [RFC6750]. In particular, in case of any failure in the validation checks listed above, the authorization server response MUST include the error code "invalid_token"."

RFC 6750 Section 3.1 defines the `WWW-Authenticate: Bearer` challenge and its `error` attribute. A token that fails any check of Section 4 (type, issuer, audience, signature or expiry) is answered with `error="invalid_token"`. The sentence says "authorization server response", but the response in question is the resource server's.

RFC 6750 treats a request with no token differently: "If the request lacks any authentication information (e.g., the client was unaware that authentication is necessary or attempted using an unsupported authentication method), the resource server SHOULD NOT include an error code or other error information."

## Why it exists

A client needs to tell three situations apart: it sent no token, it sent a bad one, or it sent a good one without enough scope. Each calls for something different: authenticate, get a new token, or ask for more. RFC 6750 says of `invalid_token`: "The client MAY request a new access token and retry the protected resource request." A resource server that answers everything with a bare 401, or with 403, leaves the client guessing. One that answers a missing token with an error code tells an unauthenticated caller more than it should.

## What non-compliance looks like

A resource server answers an expired token with 403 and a JSON body of its own design. The client's OAuth library, which refreshes on `invalid_token`, never refreshes, and users are signed out every hour.

## How ProtocolSoup tests it

`/oauth2/resource` answers a token that fails any Section 4 check with 401, `WWW-Authenticate: Bearer error="invalid_token"` and the same code in the body. A request with no `Authorization` header, or with another authentication scheme, is answered 401 with the challenge `WWW-Authenticate: Bearer` alone and no body.

`TestProtectedResourceChallengesWithoutAnErrorCodeWhenNoTokenIsPresented` checks both no-token cases, then presents a string that is not a JWT and checks the `invalid_token` answer. `TestUserInfoChallengesWithoutAnErrorCodeWhenNoTokenIsPresented` checks the same at the OpenID Provider's UserInfo endpoint. `TestProtectedResourceRejectsUnsignedAndForgedTokens` checks the challenge for three tokens that fail the signature check.

The captured failing exchange, `challenge-and-invalid-token`, sends two requests to `GET /oauth2/resource`. The first carries no `Authorization` header and is answered with the bare challenge. The second carries a token with an altered signature and is answered with `invalid_token`. There is no passing exchange: the requirement is about error responses.
