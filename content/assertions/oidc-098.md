---
id: oidc-098
name: response_type and client_id in OAuth syntax match the Request Object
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
  So that the request is a valid OAuth 2.0 Authorization Request, values
  for the response_type and client_id parameters MUST be included using the
  OAuth 2.0 request syntax, since they are REQUIRED by OAuth 2.0. The values
  for these parameters MUST match those in the Request Object, if present.
summary: With request_uri, response_type and client_id still travel as OAuth parameters and equal the Request Object's values.
aliases:
  - request_uri
  - Request Object
  - response_type
  - client_id
  - OAuth 2.0 request syntax
---
## What this requires

Section 6.2: "So that the request is a valid OAuth 2.0 Authorization Request, values for the response_type and client_id parameters MUST be included using the OAuth 2.0 request syntax, since they are REQUIRED by OAuth 2.0. The values for these parameters MUST match those in the Request Object, if present."

The Request Object may leave both parameters out. When it carries either, the value has to be the one in the query or form.

## Why it exists

The server needs `client_id` before it can read the Request Object at all: it names the Client whose registered key verifies the signature. `response_type` decides which flow runs and where the response goes. If the two copies could differ, the request the server validated as OAuth 2.0 and the request it then acted on would be different requests.

## What non-compliance looks like

An OpenID Provider takes `response_type` from the Request Object when the query has none, or lets the Request Object name another Client than the one whose key verified it.

## How ProtocolSoup tests it

`request_uri.go` merges a verified Request Object into the request. Before it does, a request whose OAuth 2.0 request syntax has no `response_type` or no `client_id` is refused with `invalid_request`. Afterwards the Request Object's `client_id` has to equal the query's, and its `response_type` has to name the same values, in any order. `TestRequestObjectByReferenceNeedsTheOAuthSyntaxParametersAndMatchingValues` merges a matching Request Object and finds its `state`, `scope` and `nonce` in the result. A Request Object without the two parameters is accepted, and so is one that lists the same `response_type` values in another order. A query without `response_type`, a query without `client_id`, a Request Object naming another Client and a Request Object asking for another `response_type` are each refused with `invalid_request`.

There is no captured exchange. A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
