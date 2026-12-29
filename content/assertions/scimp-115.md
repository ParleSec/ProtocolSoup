---
id: scimp-115
name: A client does not put userinfo in a request URI
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-client
patterns:
  - back-channel
  - bearer
problem_domains:
  - provisioning
  - authorization
related_concepts:
  - access-token
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7644
    sections: ["7.1"]
assertion_text: >-
  As stated in Section 2.7.1 of [RFC7230], a SCIM client MUST NOT generate the
  "userinfo" (i.e., username and password) component (and its "@" delimiter)
  when an "http" URI reference is generated with a message, as userinfo and
  its "@" delimiter are now disallowed in HTTP.
summary: A SCIM client does not put a username or password in the URI of a request it sends.
aliases:
  - userinfo in URI
  - credentials in targetUrl
  - "user:password@host"
  - RFC 7230 userinfo
---
## What this requires

RFC 7644 Section 7.1: "As stated in Section 2.7.1 of [RFC7230], a SCIM client MUST NOT generate the "userinfo" (i.e., username and password) component (and its "@" delimiter) when an "http" URI reference is generated with a message, as userinfo and its "@" delimiter are now disallowed in HTTP."

The rule binds the client. The part of a URI between the scheme and the host may not carry a name, a password or the `@` that would follow them, whether in the request target or in a header field. Credentials go in the `Authorization` header. A client that lets an administrator type in the address of a service provider therefore has to deal with an address that already contains them, and refusing it is the plain way.

## Why it exists

A URI travels further than the request it belongs to. It is written to access logs, proxy logs, traces and error messages, and it is copied into tickets. A password in it goes to all of those places. A SCIM client's credential can create, change and delete every account at the service provider, so one leaked line in a log is enough. The `Authorization` header is one known field, which a log can leave out.

## What non-compliance looks like

An administrator configures the client with a target of the form `https://name:password@scim.example.com/scim/v2`. The client stores it, builds each request URI from it, and puts the full address in its log and in the error it shows when a request fails. The service provider may refuse the request, or accept it and log the same address. From then on the credential has to be treated as disclosed.

## How ProtocolSoup tests it

ProtocolSoup acts as a SCIM client when a visitor has it provision a User to, or synchronise Users with, a service provider the visitor names. `normalizeSCIMTargetURL` in `handlers.go` parses the target and refuses one with a userinfo component. `handleClientProvision` and `handleClientSync` call it before they create the client, and answer 400 `invalidValue` when it refuses, so no request is sent. `doRequest` in `client.go` appends the resource path to the accepted target and sends the access token in the `Authorization` header.

`TestOutboundTargetCarriesNoUserinfo` calls `normalizeSCIMTargetURL` with three targets: an `https` one with a name and password, an `https` one with a name alone, and an `http` one on `localhost` with both. Each must be refused under the development and the production setting. A `localhost` target without userinfo must be accepted in development and returned without its trailing slash.

There is no captured exchange. The requirement binds the client, and ProtocolSoup sends SCIM requests only when a visitor has it provision a User, or synchronise its Users, to a service provider the visitor names, while a capture reaches only ProtocolSoup's own apps. The test above shows the refusal.
