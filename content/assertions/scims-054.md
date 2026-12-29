---
id: scims-054
name: ServiceProviderConfig lists the authentication schemes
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
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["5"]
assertion_text: >-
  authenticationSchemes A multi-valued complex type that specifies supported
  authentication scheme properties. [...] REQUIRED. The following
  sub-attributes are defined: type The authentication scheme. This
  specification defines the values "oauth", "oauth2", "oauthbearertoken",
  "httpbasic", and "httpdigest". REQUIRED. name The common authentication
  scheme name, e.g., HTTP Basic. REQUIRED. description A description of the
  authentication scheme. REQUIRED.
summary: Each authentication scheme in ServiceProviderConfig has a type, a name and a description, so a client can tell which credentials to use.
aliases:
  - authenticationSchemes type
  - oauthbearertoken
  - httpbasic
  - authentication scheme discovery
---
## What this requires

RFC 7643 Section 5 defines the attribute: "authenticationSchemes A multi-valued complex type that specifies supported authentication scheme properties." It is marked as required, and so are three sub-attributes of each value: "REQUIRED. The following sub-attributes are defined: type The authentication scheme. This specification defines the values "oauth", "oauth2", "oauthbearertoken", "httpbasic", and "httpdigest". REQUIRED. name The common authentication scheme name, e.g., HTTP Basic. REQUIRED. description A description of the authentication scheme. REQUIRED."

The three have different readers. `type` is a keyword for the client's code, and the specification defines five. `name` and `description` are text for a person. Two more sub-attributes, `specUri` and `documentationUri`, are optional links. A service provider lists the schemes it accepts and returns the attribute as an array even when there is only one.

## Why it exists

RFC 7644 does not fix how a SCIM client authenticates. Section 2 says "Designating the specific methods of authentication and authorization is out of scope for SCIM; however, this information is provided as a resource to implementers." Two conforming service providers can therefore accept different credentials, and a client needs to be told. A keyword alone does not help the administrator who has to obtain the credential, and a description alone does not help the client that has to choose a code path. Requiring all three serves both.

## What non-compliance looks like

A service provider returns a scheme with a `name` of `OAuth` and no `type`. The client cannot tell whether that means a bearer token, OAuth 2.0 or the older OAuth, because each has its own keyword. Another copies the example from the RFC, which lists `oauthbearertoken` and `httpbasic`, and accepts only bearer tokens. A client that prefers HTTP Basic sends a user name and a password to an endpoint that never wanted them, and gets 401 for a scheme the configuration advertised.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` returns one value, for the one scheme the service provider accepts. Its `type` is `oauthbearertoken`, its `name` is `OAuth Bearer Token`, and it has a `description`, a `specUri` that points to RFC 6750 and a `documentationUri`. `authorize` in `auth.go` takes only the Bearer scheme, so the list matches what is accepted.

`TestServiceProviderConfigAttributes` retrieves the configuration and asserts that `authenticationSchemes` has at least one value and that each value has a non-empty `type`, `name` and `description`. `TestServiceProviderConfigIsPublicAndNamesTheOneScheme` retrieves it without credentials and asserts 200 and exactly one scheme, of type `oauthbearertoken`.

The captured passing exchange is `authentication-schemes`. The conformance client sends a GET to `/ServiceProviderConfig`, and each value of the response's `authenticationSchemes` has a `type`, a `name` and a `description`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
