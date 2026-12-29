---
id: scimp-001
name: A service provider names its HTTP authentication schemes
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
  - bearer
problem_domains:
  - provisioning
  - authorization
related_concepts:
  - access-token
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["2"]
assertion_text: >-
  As per Section 4.1 of [RFC7235], a SCIM service provider SHALL indicate
  supported HTTP authentication schemes via the "WWW-Authenticate" header.
summary: A SCIM service provider tells an unauthenticated client which HTTP authentication schemes it supports in the WWW-Authenticate header.
aliases:
  - WWW-Authenticate
  - 401 Unauthorized
  - Bearer challenge
  - SCIM authentication scheme
---
## What this requires

RFC 7644 Section 2: "As per Section 4.1 of [RFC7235], a SCIM service provider SHALL indicate supported HTTP authentication schemes via the "WWW-Authenticate" header."

SCIM defines no scheme of its own. The section begins: "The SCIM protocol is based upon HTTP and does not itself define a SCIM-specific scheme for authentication and authorization." It goes on to name several that could be used, among them bearer tokens, proof-of-possession tokens and TLS client authentication. A service provider picks, and the header is how it says what it picked. RFC 7235 Section 4.1 has a server send the header with each 401 response, holding at least one challenge that names a scheme. For a service provider that takes OAuth 2.0 access tokens, that scheme is `Bearer`.

## Why it exists

Because SCIM leaves the scheme open, a client that knows only the base URI cannot know how to authenticate. A 401 on its own says that the request was not accepted and not what would be. The header turns the refusal into an instruction that generic HTTP software also understands. It separates two cases a client has to treat differently: the wrong kind of credential, and the right kind with a value that is no longer good.

## What non-compliance looks like

A client sends `GET /scim/v2/Users` without credentials and gets 401 with a JSON error and no `WWW-Authenticate` header. It cannot tell whether to send a bearer token, a client certificate or something else, and an administrator tries them in turn. Some service providers answer 403 or redirect to a sign-in page. The client then reads an HTML page as a SCIM response, or reports a permission problem when no credentials were sent.

## How ProtocolSoup tests it

`authorize` in `auth.go` looks at the `Authorization` header of a request. If the scheme is not `Bearer`, or the header is absent, it calls `refuse`, which sets `WWW-Authenticate` to `Bearer realm="scim"` and answers 401 with a SCIM error body. `refuse` sets the header on every refusal it sends. For a token that fails validation the challenge adds `error="invalid_token"`, and for a token without the needed scope the answer is 403 with `insufficient_scope`.

`TestRequestWithoutCredentialsIsChallengedWithBearer` sends `GET /scim/v2/Users` twice, once with no `Authorization` header and once with the `Basic` scheme. For both it asserts 401 and a `WWW-Authenticate` value of exactly `Bearer realm="scim"`, with no error code. It also asserts that the body has `status` as the string `401` and no `scimType`, and that its media type is the SCIM one.

There is no captured passing exchange. The header is sent with the 401 that challenges a request, so every exchange that shows it is a refusal. The captured failing exchange is `request-without-credentials`, and it is that response. The conformance client sends a GET to `/scim/v2/Users` with no `Authorization` header. The service provider answers 401, and the `WWW-Authenticate` header of the response names the `Bearer` scheme.
