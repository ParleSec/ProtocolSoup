---
id: atjwt-016
name: scope claim present when the request carried scope
protocols:
  - oauth2
use_cases:
  - delegated-api-access
actors:
  - authorization-server
  - resource-server
patterns:
  - bearer
  - audience-restricted
problem_domains:
  - authorization
related_concepts:
  - access-token
  - jwt
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["2.2.3"]
assertion_text: >-
  If an authorization request includes a scope parameter, the
  corresponding issued JWT access token SHOULD include a "scope" claim as
  defined in Section 4.2 of [RFC8693].
summary: When the request carried a scope parameter, the JWT access token carries a scope claim.
aliases:
  - scope claim access token
  - access token scope
  - granted scope in token
---
## What this requires

Section 2.2.3: "If an authorization request includes a scope parameter, the corresponding issued JWT access token SHOULD include a "scope" claim as defined in Section 4.2 of [RFC8693]."

RFC 8693 defines the claim as a JSON string holding the scope values separated by spaces, the same form as the request parameter. It holds the scope that was granted, which may be narrower than what was asked for.

## Why it exists

Scope is how the user and the authorization server limit what a token may do. With an opaque token the resource server learns the scope by introspection. With a JWT it reads the token, so the limit has to be in the token. If the claim is missing, a resource server can only assume full access or refuse everything.

## What non-compliance looks like

An authorization server records the granted scope in its database and issues JWTs without a `scope` claim. APIs that validate locally cannot enforce scope, so a token granted for reading can write.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. `TestAccessTokenScopeBelongsToTheResourceItsAudienceNames` requests tokens for three seeded clients, each with a `scope` parameter, and checks that the `scope` claim of each token equals the scope requested.

The captured passing exchange is `scope-claim`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. The request carried a `scope` parameter, and the token carries a `scope` claim with the same space-separated values. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
