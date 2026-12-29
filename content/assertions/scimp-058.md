---
id: scimp-058
name: A PATCH with the attributes parameter returns 200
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
    sections: ["3.5.2"]
assertion_text: >-
  The server MUST return a 200 OK if the "attributes" parameter is specified
  in the request.
summary: A PATCH request with the attributes query parameter is answered with 200 and the attributes asked for, never with 204.
aliases:
  - attributes query parameter
  - PATCH ?attributes=
  - 204 with attributes
  - partial representation
---
## What this requires

RFC 7644 Section 3.5.2: "The server MUST return a 200 OK if the "attributes" parameter is specified in the request."

A service provider may otherwise answer a successful PATCH with 204 and no body. A client that puts `attributes` in the query has asked for a representation, so the 204 is no longer open. What the 200 contains is in Section 3.9: "When specified, the default list of attributes SHALL be overridden, and each resource returned MUST contain the minimum set of resource attributes and any attributes or sub-attributes explicitly requested by the "attributes" parameter." The minimum set is the attributes whose `returned` characteristic is `always`, such as `id`. The parameter goes in the request URI, not in the PATCH body.

## Why it exists

The two halves of the PATCH response rules would otherwise conflict. One lets the service provider send no body, and the other lets a client name the attributes it wants in the body. A client that asks for `attributes=meta.version` after a change needs that value for its next `If-Match`. If a 204 were allowed there, the client would have to send a GET, and another client could have changed the resource by then. The rule also gives a client a way to get a small answer: it can name one attribute of a large Group and does not get the members back.

## What non-compliance looks like

A client sends a PATCH to `/Users/2819c223-7f76-453a-919d-413861904646?attributes=title`. The service provider answers every PATCH with 204, and this one too. The client looks for the title in a body that is not there and reports an error for a change that was made. In a milder form the service provider answers 200 and ignores the parameter, and the client gets every attribute of the User, including personal data it chose not to ask for.

## How ProtocolSoup tests it

`handlePatchUser` and `handlePatchGroup` in `handlers.go` read the parameter with `requestProjection` before they apply the operations, and `projectionOf` in `query.go` parses the names. The handlers always answer a successful PATCH with 200. `writeResource` applies the selection to the body through `apply` in `query.go`, which keeps the attributes named and those that are always returned.

`TestAttributesToReturn` covers `attributes` and `excludedAttributes` on several operations. For PATCH it sends a `replace` of `title` to a User with `?attributes=title`, and asserts that the body has exactly the attributes `id`, `schemas` and `title`. It does not check the status code of that response. `TestAttributesApplyToCreateReplaceAndPatch` does: it sends a `replace` of `title` with `?attributes=nickName`, and asserts 200 and a body with exactly `id`, `nickName` and `schemas`. It also covers `attributes` on POST and PUT, and `excludedAttributes` on PUT.

The captured passing exchange is `patch-with-attributes`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It sends a PATCH to a User it created with the query parameter `attributes=title`. The service provider answers 200 with a representation that has the title and no `userName`. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
