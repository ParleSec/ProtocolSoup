---
id: atjwt-015
name: sub identifies the client when no resource owner is involved
protocols:
  - oauth2
use_cases:
  - service-to-service-auth
actors:
  - authorization-server
  - resource-server
  - confidential-client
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
    sections: ["2.2"]
assertion_text: >-
  In cases of access tokens obtained through grants where no resource
  owner is involved, such as the client credentials grant, the value of
  "sub" SHOULD correspond to an identifier the authorization server uses
  to indicate the client application.
summary: When no resource owner takes part in the grant, the sub of the access token identifies the client.
aliases:
  - sub client credentials
  - access token subject client
  - machine token subject
---
## What this requires

The entry for `sub` in Section 2.2 has a second case: "In cases of access tokens obtained through grants where no resource owner is involved, such as the client credentials grant, the value of "sub" SHOULD correspond to an identifier the authorization server uses to indicate the client application."

A client that authenticates as itself is the subject of its own token. The identifier is whatever the authorization server uses for that client, commonly the `client_id`.

## Why it exists

`sub` is required in every token, so a grant with no user still needs a subject. Using the client keeps the claim meaningful: the resource server can attribute the call to the service that made it.

Section 5 warns about the two kinds of subject sharing one claim. If the client identifier is used as `sub`, "the authorization server should prevent clients from registering an arbitrary client_id value, as this would allow malicious clients to select the sub of a high-privilege resource owner and confuse any authorization logic on the resource server relying on the "sub" value."

## What non-compliance looks like

An authorization server writes a fixed string such as `service` in `sub` for all client credentials tokens. A resource server cannot tell one calling service from another by subject, and per-service authorization has to be rebuilt on some other claim.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues every access token as a JWT of this profile, built by `CreateAccessToken` in `backend/internal/crypto/jwt.go`. For the client credentials grant it sets `sub` to the `client_id`. The seeded clients have fixed identifiers that are not user names. `TestAccessTokenSubjectIsTheClientOrTheResourceOwner` obtains a client credentials token and checks that `sub` and `client_id` are both the client's identifier.

The captured passing exchange is `sub-is-the-client`. The conformance client requests a client credentials token as `machine-client` and decodes the access token from the token response. No resource owner takes part, and `sub` is `machine-client`, the same value as `client_id`. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
