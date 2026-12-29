---
id: scimp-098
name: "Accept: application/scim+json is supported"
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.8"]
assertion_text: >-
  Service providers MUST support the "Accept" header "Accept:
  application/scim+json" and SHOULD support the header "Accept:
  application/json", both of which specify JSON documents conforming to
  [RFC7159].
summary: "A SCIM service provider supports Accept: application/scim+json, should support application/json, and uses the first when the client names no format."
aliases:
  - "Accept: application/scim+json"
  - "Accept: application/json"
  - SCIM media type
  - SCIM Content-Type
---
## What this requires

RFC 7644 Section 3.8: "Service providers MUST support the "Accept" header "Accept: application/scim+json" and SHOULD support the header "Accept: application/json", both of which specify JSON documents conforming to [RFC7159]."

A request that asks for `application/scim+json` has to be answered in that media type. Support for `application/json` is recommended, and the document is the same JSON under the other label. A request with no `Accept` header has a defined answer too: "The format defaults to "application/scim+json" if no format is specified."

## Why it exists

`application/scim+json` tells a recipient that the JSON is a SCIM message and not some other JSON document. General HTTP libraries often know only `application/json`: they send it in `Accept`, and some refuse to parse a body with any other label. The mandatory type gives every client and service provider one format in common, and the recommended one lets a general client take part. Because the document is the same either way, the choice affects only the label.

## What non-compliance looks like

A client sends `Accept: application/scim+json`, and the service provider answers 406, or answers 200 with the `Content-Type` `text/html` and an error page. A less visible fault is a service provider that ignores `Accept: application/json` and labels every response `application/scim+json`. The client's HTTP library sees a type it does not know and hands back an unparsed string, and the client reports an empty result.

## How ProtocolSoup tests it

`acceptJSON` in `handlers.go` wraps every SCIM endpoint. The handlers label their responses `application/scim+json`. When the `Accept` header gives `application/json` a higher weight than `application/scim+json`, `acceptJSON` changes the label to `application/json` as the header is written. The body is not touched. The weight of a media type is the `q` value of the most specific range that matches it: the type itself, then `application/*`, then `*/*`. It is 1 when the range has no `q`, and 0 when no range matches. On equal weights the default, `application/scim+json`, stands.

`TestResponseMediaTypeFollowsAccept` sends 14 GET requests to `/Users` and asserts 200 and the Content-Type of each. With no `Accept` header, with `application/scim+json` and with `*/*` the response is `application/scim+json`. With `application/json`, with or without a `charset` parameter, it is `application/json`. When both types are listed with equal weight, or `application/json` is listed beside `*/*`, `application/scim+json` is used. When `q` values rank them, the higher one is used: `application/json, application/scim+json;q=0.9` gets `application/json`, and `application/json;q=0.2, application/scim+json;q=0.8` gets `application/scim+json`. A type with `q=0` is not used while the other is acceptable. One more request, for an unknown User with `Accept: application/json`, is answered 404 with the Content-Type `application/json`, so errors follow the header too.

The captured passing exchange is `accept-header`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, retrieves twice a User it created. The first GET carries `Accept: application/scim+json`, and the response is labelled `application/scim+json`. The second carries `Accept: application/json`, and the same JSON document is labelled `application/json`. The token request and the requests that create and delete the User are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider accepts, and no request a client sends is refused under it.
