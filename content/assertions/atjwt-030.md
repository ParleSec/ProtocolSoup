---
id: atjwt-030
name: Resource server rejects alg none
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
  The resource server MUST reject any JWT in which the value of "alg" is
  "none".
summary: A resource server rejects any JWT whose alg header is none.
aliases:
  - alg none rejected
  - unsecured JWT resource server
  - none algorithm attack
---
## What this requires

Section 4: "The resource server MUST reject any JWT in which the value of "alg" is "none"."

The signature is verified with the algorithm the header names. If the header names `none`, there is nothing to verify, and a library that follows the header would report success. The profile closes that door explicitly: such a token is refused, whatever its claims say.

## Why it exists

The algorithm comes from the token, and the token comes from the caller. A verifier that lets the caller choose "no signature" has no check at all. This has been a practical attack on JWT libraries for years: take a valid token, change the header to `none`, drop the signature, edit the claims. The rule on the authorization server side, never to issue such a token, does nothing to stop an attacker from writing one.

## What non-compliance looks like

A resource server calls a JWT library's decode function with verification driven by the header. A caller sends a token with `"alg":"none"`, an empty signature and `"scope":"admin"`, and it is accepted.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. It takes the verification key from the authorization server's own key set, by the family of the algorithm the header names, and refuses a header that names anything outside the RSA, ECDSA and EdDSA families. `none` is one of those. A token that fails is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the same error code in the body.

`TestProtectedResourceRejectsUnsignedAndForgedTokens` builds an unsigned token from one the server issued: the same claims, a header with `alg` `none` and `typ` `at+jwt`, and an empty signature part. The resource answers 401 `invalid_token`.

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. Its `alg` is `RS256`. The failing one, `alg-none`, obtains a token as `machine-client`, keeps its claims, replaces its header with one whose `alg` is `none` and removes the signature. The resource answers 401 `invalid_token`.
