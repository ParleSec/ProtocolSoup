---
id: atjwt-034
name: Authorization claims used to decide the call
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 9068
    sections: ["4"]
assertion_text: >-
  If the JWT access token includes authorization claims as described in
  Section 2.2.3, the resource server SHOULD use them in combination with
  any other contextual information available to determine whether the
  current call should be authorized or rejected.
summary: A resource server uses the authorization claims in a JWT access token, such as scope, to decide whether to allow the call.
aliases:
  - scope enforcement resource server
  - insufficient_scope
  - authorization claims
---
## What this requires

Section 4 ends: "If the JWT access token includes authorization claims as described in Section 2.2.3, the resource server SHOULD use them in combination with any other contextual information available to determine whether the current call should be authorized or rejected."

Section 2.2.3 covers `scope` and the `groups`, `roles` and `entitlements` claims. A token that passes validation is authentic. Whether it permits this request is a second question, and these claims are what the resource server answers it with. How is left to the resource server: "Details about how a resource server performs those checks is beyond the scope of this profile specification."

## Why it exists

Validation establishes that the token is from the right issuer, for this resource, and current. It says nothing about what the token allows. The user approved particular scope values and the authorization server recorded them in the token. If the resource server ignores them, every valid token is a full-access token and the consent screen meant nothing.

## What non-compliance looks like

A resource server validates signature, issuer, audience and expiry and then serves any request. A token granted with `scope` `profile` deletes records, because nothing looked at `scope`.

## How ProtocolSoup tests it

`/oauth2/resource` is the protected resource of the authorization server at `/oauth2`. It validates each access token with `ValidateAccessToken` in `backend/internal/crypto/jwt.go`, which makes the checks of Section 4 and reports which one failed. After validation it requires at least one scope value that has meaning at this resource. A token whose `scope` is empty, or holds only values of the SSF or SCIM resources, is answered 403 with `error` `insufficient_scope`.

`TestProtectedResourceChecksValidityExpiryAndScope` mints a good token for this resource (200), one with an altered signature and one already expired (401 `invalid_token`), and three whose scope does not cover the resource (403 `insufficient_scope`, with nothing returned).

The captured passing exchange, `token-as-issued`, obtains a client credentials access token as `machine-client` for scope `api:read` and presents it, unchanged, to `GET /oauth2/resource`, which answers 200. Its `scope`, `api:read`, has meaning at this resource. There is no failing exchange. A token this resource refuses for its scope would name the resource in `aud` and carry a scope with no meaning there. The authorization server issues no such token on request (ATJWT-017), and the conformance client cannot sign one. The self-test covers the refusal.
