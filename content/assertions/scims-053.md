---
id: scims-053
name: authenticationSchemes is readable without authentication
protocols:
  - scim
use_cases:
  - user-provisioning
  - discovery
actors:
  - scim-service-provider
patterns:
  - back-channel
  - bearer
  - metadata-discovery
problem_domains:
  - provisioning
  - discovery
  - authorization
related_concepts:
  - access-token
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7643
    sections: ["5"]
assertion_text: >-
  To enable seamless discovery of configurations, the service provider SHOULD,
  with the appropriate security considerations, make the authenticationSchemes
  attribute publicly accessible without prior authentication.
summary: A client can read the authentication schemes a service provider supports before it has any credentials for it.
aliases:
  - authenticationSchemes
  - unauthenticated ServiceProviderConfig
  - public SCIM discovery
  - 401 on ServiceProviderConfig
---
## What this requires

RFC 7643 Section 5 says of `authenticationSchemes`: "To enable seamless discovery of configurations, the service provider SHOULD, with the appropriate security considerations, make the authenticationSchemes attribute publicly accessible without prior authentication."

The attribute is part of `ServiceProviderConfig`, so in practice the service provider answers a GET of that endpoint that has no `Authorization` header. The sentence covers this one attribute. It says nothing about `/Schemas`, `/ResourceTypes` or any resource, and a service provider can require authentication for all of those. The security considerations it mentions fall to the implementer: a document served to anyone should name features and schemes, and nothing about a tenant or a User.

## Why it exists

The attribute tells a client how to authenticate. If reading it requires authentication, the client needs the answer before it can ask the question, and someone has to configure the scheme by hand. The RFC gives the purpose in the sentence itself: "To enable seamless discovery of configurations". There is a second source for the same information, since RFC 7644 Section 2 has a service provider "indicate supported HTTP authentication schemes via the "WWW-Authenticate" header". That header comes with a refusal. The configuration gives the client a description and a link to a specification without a failed request.

## What non-compliance looks like

A client sends a GET to `/ServiceProviderConfig` with no `Authorization` header, and the service provider answers 401. A setup tool that wants to show the administrator which kind of credential to enter cannot. It guesses HTTP Basic or asks for a token without knowing whether one is accepted. The opposite error is to open more than the sentence asks for, by dropping authentication from every discovery endpoint or from the resources because one document is public.

## How ProtocolSoup tests it

`RegisterRoutes` in `plugin.go` registers `GET /ServiceProviderConfig` outside the group of routes that use `authorize`. Every other SCIM endpoint is inside that group and needs an access token. `GetServiceProviderConfig` in `discovery.go` builds the document, which names features, limits and the one scheme the service provider accepts, and no resource.

`TestServiceProviderConfigIsPublicAndNamesTheOneScheme` sends a GET to `/scim/v2/ServiceProviderConfig` with no credentials and asserts 200. It asserts that `authenticationSchemes` holds one value, of type `oauthbearertoken`. It then checks that the opening is no wider than that: a GET without credentials of `/scim/v2/Schemas`, `/scim/v2/ResourceTypes` and `/scim/events`, the provisioning event log, is answered 401 each time.

The captured passing exchange is `configuration-without-authentication`. The conformance client sends a GET to `/scim/v2/ServiceProviderConfig` with no `Authorization` header. The service provider answers 200, and the response lists its authentication schemes. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
