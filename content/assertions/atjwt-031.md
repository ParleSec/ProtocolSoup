---
id: atjwt-031
name: Signature checked with the authorization server's keys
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
  - key-management
related_concepts:
  - access-token
  - jwt
  - jwks
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  The resource server MUST use the keys provided by the authorization
  server.
summary: A resource server verifies JWT access tokens only with keys the authorization server provides.
aliases:
  - authorization server keys
  - jwks_uri validation
  - token signed by unknown key
---
## What this requires

Section 4: "The resource server MUST use the keys provided by the authorization server."

The verification key is one the authorization server published, normally the JWK Set at its `jwks_uri`. It is not a key found in the token, such as a `jwk` or `x5c` header, and it is not a key fetched from a URL the token names.

## Why it exists

A signature proves that the holder of some private key signed the token. It proves the authorization server signed it only if the public key came from the authorization server. If the token can supply its own key, an attacker signs with theirs and includes it.

Section 5 adds what follows from trusting the whole published set: "an attacker just needs to compromise any key among the ones published to be able to generate and sign JWTs that will be accepted as valid by the resource server."

## What non-compliance looks like

A resource server verifies with the key in the token's `jwk` header when one is present, or follows a `jku` header to fetch a key set. An attacker signs a token with their own key and points the header at it.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. It verifies with the key of the authorization server's JWK Set that the token's `kid` names: a current key, or a key that a rotation retired and the set still holds. That is the set the server publishes at its `jwks_uri`. It takes no key from the token, and a token with no `kid`, or with one that names no key of the set, is refused. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceRejectsUnsignedAndForgedTokens` signs a token with a second, freshly generated key set, under the right issuer, audience and type. The resource answers 401 `invalid_token`. `TestAccessTokenIsSignedWithRS256UnderAPublishedKey` and `TestAccessTokenValidatesWithThePublishedMetadataAlone` check that an issued token verifies under the published JWK Set.

`TestAccessTokenSignedBeforeAKeyRotationIsVerifiedWithTheKeyItsKidNames` obtains a token, rotates the server's keys, and presents the token to the resource and to the introspection endpoint. Both accept it after the rotation, and again after a restart a minute before the retired key leaves the JWK Set. Once the key has left, the resource answers 401 `invalid_token` and introspection answers `active` false. `TestUserInfoVerifiesAnAccessTokenWithTheKeyItsKidNames` does the same at the OpenID Provider's UserInfo endpoint, and `TestJWTIsVerifiedWithTheKeyItsKidNames` presents the validator with tokens that name the wrong key, no key, or a key of another algorithm.

The captured passing exchange, `signed-by-a-published-key`, fetches the metadata and JWK Set, requests a token, verifies it under a key of that set, and presents it to the resource, which accepts it. The failing one, `signed-by-a-key-the-server-never-published`, keeps the token's header and claims and signs them again with an RSA key generated for the run. The header still names the server's key identifier, and the resource answers 401 `invalid_token`.
