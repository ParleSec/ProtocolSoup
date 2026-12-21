---
id: oidc-099
name: scope with openid is passed in OAuth syntax alongside request_uri
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - front-channel-redirect
  - signed-assertion
problem_domains:
  - authentication
  - authorization
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["6.2"]
assertion_text: >-
  Even if a scope parameter is present in the referenced Request Object, a
  scope parameter MUST always be passed using the OAuth 2.0 request syntax
  containing the openid scope value to indicate to the underlying OAuth 2.0
  logic that this is an OpenID Connect request.
summary: With request_uri, a scope parameter containing openid still travels as an OAuth parameter.
aliases:
  - request_uri
  - Request Object
  - openid scope
  - OAuth 2.0 request syntax
---
## What this requires

Section 6.2: "Even if a scope parameter is present in the referenced Request Object, a scope parameter MUST always be passed using the OAuth 2.0 request syntax containing the openid scope value to indicate to the underlying OAuth 2.0 logic that this is an OpenID Connect request."

The Request Object's `scope` still supersedes the query's. The query's copy is there so the request is recognisable as OpenID Connect before the Request Object is fetched.

## Why it exists

An authorization server decides whether a request is an OpenID Connect request from `scope`. With `request_uri` the Request Object is somewhere else, and fetching it is itself OpenID Connect processing. The `openid` value in the plain parameters is what tells the server to do that.

## What non-compliance looks like

An OpenID Provider accepts a `request_uri` request with no `scope` in the query because the Request Object has one. Clients written against it then fail at every other provider.

## How ProtocolSoup tests it

`request_uri.go` refuses a `request_uri` request with `invalid_request` when the OAuth 2.0 request syntax carries no `scope`, or a `scope` without `openid`, whatever the Request Object says. `TestRequestObjectByReferenceNeedsTheOAuthSyntaxParametersAndMatchingValues` sends a Request Object whose `scope` is `openid email`. With `scope=openid` in the query it is accepted and the merged `scope` is the Request Object's. With no `scope` in the query, and with `scope=email` in the query, it is refused with `invalid_request`.

There is no captured exchange. A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
