---
id: atjwt-025
name: Distinct aud value for each resource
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 9068
    sections: ["5"]
assertion_text: >-
  To prevent cross-JWT confusion, authorization servers MUST use a
  distinct identifier as an "aud" claim value to uniquely identify access
  tokens issued by the same issuer for distinct resources.
summary: An authorization server gives each resource its own aud value, so a token for one is never taken for another.
aliases:
  - cross-JWT confusion
  - distinct audience per resource
  - audience uniqueness
---
## What this requires

Section 5: "To prevent cross-JWT confusion, authorization servers MUST use a distinct identifier as an "aud" claim value to uniquely identify access tokens issued by the same issuer for distinct resources."

One issuer, several resources, one audience value each. Two resources never share an identifier, and no resource is identified by a value that would also match another, such as the issuer itself used for everything.

## Why it exists

Every token from one issuer is signed with the same keys and has the same `iss`. The audience is the only claim that separates a token for the payments API from a token for the profile API. If the two share a value, each accepts the other's tokens, and a compromised or curious resource server can replay what it receives against its neighbour. The profile points to RFC 8725 Section 2.8 for the general form of the attack.

## What non-compliance looks like

An authorization server uses its own issuer URL as the audience of every access token. All the APIs behind it accept all its tokens, and scope is the only thing standing between a low-value API and a high-value one.

## How ProtocolSoup tests it

The authorization server at `/oauth2` issues tokens for three resources, each with its own identifier. `TestAccessTokenScopeBelongsToTheResourceItsAudienceNames` requests a token for each and fails if any two carry the same `aud`. `TestSCIMClientCredentialsTokenNamesTheSCIMResource` checks the SCIM audience by value, and checks through introspection that the SCIM service provider is told the token is active while the SSF Transmitter is not.

The captured passing exchange, `distinct-aud-per-resource`, requests one token as `machine-client` for `api:read` and one as `scim-client` for `scim.read`. The two come from the same issuer and their `aud` claims are two different identifiers. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it. A resource refusing a token issued for another is shown under ATJWT-028.
