---
id: atjwt-021
name: Default resource indicator inferred from scope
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
    sections: ["3"]
assertion_text: >-
  If a "scope" parameter is present in the request, the authorization
  server SHOULD use it to infer the value of the default resource
  indicator to be used in the "aud" claim.
summary: With no resource parameter, the authorization server works out the default audience from the requested scope.
aliases:
  - scope to audience
  - infer resource from scope
  - default resource from scope
---
## What this requires

Section 3: "If a "scope" parameter is present in the request, the authorization server SHOULD use it to infer the value of the default resource indicator to be used in the "aud" claim."

The scope a client asks for says which API it means to call. A request for `scim.read` is a request to read from the SCIM service provider. The authorization server uses that to choose the audience when the client has not named one. How it maps scope to resource is left open: "The mechanism through which scopes are associated with default resource indicator values is outside the scope of this specification."

## Why it exists

An authorization server that fronts several APIs cannot use one fixed default: the token would name the wrong resource for most requests. The scope is the only signal the request carries about its target. Inferring from it gives clients that have never heard of resource indicators a token with the right audience.

## What non-compliance looks like

An authorization server serves three APIs and stamps every token without a `resource` parameter with the audience of the first. Tokens requested for the other two fail their audience check, or those APIs stop checking.

## How ProtocolSoup tests it

`scopeResource` in the OAuth 2.0 plugin maps each scope value to the resource that defines it, and `tokenAudience` uses that resource as the default audience. `TestAccessTokenScopeBelongsToTheResourceItsAudienceNames` requests tokens for `api:read api:write`, `ssf.read ssf.manage` and `scim.read scim.write`, none with a `resource` parameter, and checks that the three tokens carry three different audiences, each the resource of its scope. `TestSCIMClientCredentialsTokenNamesTheSCIMResource` and `TestSSFClientCredentialsIssuesShortLivedResourceAudience` check the SCIM and SSF audiences by value.

The captured passing exchange, `scope-selects-the-default-resource`, requests one token as `machine-client` for `api:read` and one as `scim-client` for `scim.read`, neither with a `resource` parameter. The first names `/oauth2/resource` in `aud` and the second names the SCIM service provider. There is no failing exchange. The requirement says what the authorization server issues, and no request a client sends is refused under it.
