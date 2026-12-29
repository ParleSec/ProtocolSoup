---
id: scims-006
name: The order of attributes in a JSON object carries no meaning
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["2.3.8"]
assertion_text: >-
  Servers and clients MUST NOT require or expect attributes to be in any
  specific order when an object is either generated or analyzed.
summary: SCIM clients and service providers read and write JSON objects without depending on the order of the attributes in them.
aliases:
  - attribute order
  - JSON member order
  - order of attributes in a SCIM request
  - schemas not first
---
## What this requires

RFC 7643 Section 2.3.8: "Servers and clients MUST NOT require or expect attributes to be in any specific order when an object is either generated or analyzed."

The sentence before it states the principle for complex attributes: "The order of the component attributes is not significant." Section 2.4 repeats it for the objects in a multi-valued attribute: "As with complex attributes, the order of sub-attributes is not significant."

A receiver therefore finds each attribute by its name. It accepts a User with `schemas` at the end, a `name` whose `givenName` comes before its `familyName`, and an extension object ahead of the core attributes. The rule binds clients as well, so a client may not depend on the order in which a service provider writes a response.

## Why it exists

JSON objects are unordered collections, and many libraries write their members in alphabetical, insertion or hash order. A sender often has no control over it. A receiver that depended on order would work with one client library and fail with another, for two bodies that say the same thing. The temptation is greatest with `schemas`, because a streaming parser would like to know the schema before it reads the attributes. The rule makes that the parser's problem and keeps it off the wire.

## What non-compliance looks like

A service provider parses the body as a stream and expects `schemas` first. A client whose library sorts member names sends `emails`, `name`, `schemas`, `userName`, and gets 400 for a valid User. In the other direction, a client compares the text of two responses to detect a change. The service provider writes the same User with its members in another order, and the client sees a change that did not happen and sends an update for it.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` decodes the whole body into the `User` structure of `resources.go`, which matches members by name. `checkUser` then checks the decoded resource, so no check sees the order the members came in.

`TestOrderAndCaseOfNamesDoNotMatter` creates two Users with the same name and enterprise attributes. The first body has `schemas` first and the extension last. The second has the extension first, `schemas` last and the sub-attributes of `name` reversed, and also writes several attribute names in another letter case. The test asserts 201 for both, equal `name` objects and equal extension objects in the two responses, and that each `schemas` array holds the same two URIs.

The captured passing exchange is `attributes-in-any-order`. The conformance client creates a User with POST. The body puts `schemas` last, and the sub-attributes of `name` before the attributes around them. The service provider answers 201 with the User. The token request and the clean-up are not recorded. There is no captured failing exchange, because the requirement describes what the service provider accepts, and no client request is refused under it.
