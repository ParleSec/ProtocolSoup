---
id: scimp-014
name: Unrecognized query parameters are ignored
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2"]
assertion_text: >-
  SCIM service providers MAY support additional query parameters not specified
  here and SHOULD ignore any query parameters they do not recognize instead of
  rejecting the query for versioning compatibility reasons.
summary: A service provider ignores query parameters it does not recognize and answers the query, instead of refusing it.
aliases:
  - unknown query parameter
  - unrecognized query parameters
  - cursor parameter
  - SCIM versioning compatibility
---
## What this requires

RFC 7644 Section 3.4.2: "SCIM service providers MAY support additional query parameters not specified here and SHOULD ignore any query parameters they do not recognize instead of rejecting the query for versioning compatibility reasons."

A service provider reads the parameters it knows, such as `filter`, `sortBy`, `startIndex`, `count` and `attributes`, and answers as if the others were not there. The rule is about names it does not recognize. A parameter it does know with a value that makes no sense, such as `count=abc`, is a different matter and can be refused. So can an attribute operator it does not know inside a `filter`: Section 3.4.2.2 requires a 400 for that.

## Why it exists

The sentence names its reason, versioning compatibility. A client is written against the features of one service provider, or against a later extension of the protocol, and is then pointed at another. If each unknown parameter were an error, a client would need a separate request format for every service provider it talks to. Ignoring the parameter has a cost as well, because the client is not told that it had no effect. A client that depends on an extra parameter therefore has to check the response for signs that it was applied.

## What non-compliance looks like

A client sends `GET /Users?filter=userName eq "bjensen"&apiVersion=3`, with the filter percent-encoded. The service provider knows no `apiVersion` and answers 400. The filter was valid and the User exists, but the client gets no answer to it, and may conclude that the User is missing and create it. Another service provider hands every parameter to its database layer, takes `cursor` for an attribute to match, and returns an empty list with 200. That is worse, because nothing shows that the query was misread.

## How ProtocolSoup tests it

`queryFromURL` in `query.go` asks the request URL for the parameters it knows by name and looks at no others, so a parameter it does not recognize has no effect on the query. Names are matched exactly.

`TestUnrecognizedQueryParametersAreIgnored` runs a filter that matches three Users, then repeats it three times with something added: `cursor=abc`; `apiVersion=3` and `trace=on`; and `Filter=nothing`, whose capital letter makes it another name than `filter`. It asserts 200 and the same three Users each time. It also retrieves one User with `?expand=groups` added and asserts 200.

The captured passing exchange is `unrecognized-parameters-ignored`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It queries for the User it created, with two query parameters the service provider does not define, `cursor` and `apiVersion`. The service provider answers 200 with the User. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts or does, and no request a client sends is refused under it.
