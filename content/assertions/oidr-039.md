---
id: oidr-039
name: An invalid Registration Access Token gets an RFC 6750 error
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - bearer
  - back-channel
problem_domains:
  - federation
  - authorization
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.4"]
assertion_text: >-
  If the Registration Access Token used to make this request is not valid, the
  server MUST respond with an error as described in OAuth Bearer Token Usage
  [RFC6750].
summary: "A request with a token that is not valid is answered with a WWW-Authenticate: Bearer challenge carrying invalid_token. A request with no token is challenged with no error code."
aliases:
  - WWW-Authenticate
  - invalid_token
  - Registration Access Token
---
## What this requires

Section 4.4: "If the Registration Access Token used to make this request is not valid, the server MUST respond with an error as described in OAuth Bearer Token Usage [RFC6750]."

The Registration Access Token is an OAuth 2.0 Bearer Token, so a refusal follows RFC 6750: a `WWW-Authenticate` header with the `Bearer` scheme. For a token that is not valid the header carries `error="invalid_token"`.

RFC 6750 treats a request with no token differently. Section 3.1: "If the request lacks any authentication information (e.g., the client was unaware that authentication is necessary or attempted using an unsupported authentication method), the resource server SHOULD NOT include an error code or other error information." Such a request is answered with a challenge that names the realm and nothing else.

## Why it exists

A Client library that handles bearer tokens already knows how to read this header. An error in the standard form tells it whether to stop, because the token is no good, or to send one, because it sent none.

## What non-compliance looks like

A server answers a bad token with 401 and a JSON body and no `WWW-Authenticate` header. Or it answers a request that carried no credentials at all with `invalid_token`, as if a token had been presented.

## How ProtocolSoup tests it

`authenticateRegistrationManagement` in `registration.go` answers a presented token that does not match with `writeBearerError`, and a request with no bearer token with `challengeRegistrationManagement`. `TestClientConfigurationEndpointAnswers401WithABearerErrorAndNever404` sends seven kinds of bad request by GET, PUT and DELETE, and each answer has a `Bearer` challenge with `error="invalid_token"`. `TestClientConfigurationRequestWithNoTokenIsChallengedWithoutAnErrorCode` sends requests with no `Authorization` header, with Basic authentication, with `Bearer` and no token and with an unknown scheme. Each is answered 401 with a challenge that is the scheme and a realm, and with no body.

There are two captured failing exchanges. In `read-with-a-token-that-was-never-issued`: The conformance client registers a Client, which is not recorded, and sends a Client Read Request with a Bearer token the OpenID Provider never issued. The endpoint answers 401 with a WWW-Authenticate: Bearer challenge that carries error="invalid_token". The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. In `read-with-no-token`: The conformance client registers a Client, which is not recorded, and sends a Client Read Request with no Authorization header. The endpoint answers 401 with a WWW-Authenticate: Bearer challenge that names a realm and carries no error code, as RFC 6750 Section 3.1 has it for a request with no authentication information. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
