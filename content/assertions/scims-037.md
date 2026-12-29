---
id: scims-037
name: The writeOnly password is never returned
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
    sections: ["4.1.1"]
assertion_text: >-
  The mutability of the password attribute is "writeOnly", indicating that the
  value MUST NOT be returned by a service provider in any form (the attribute
  characteristic "returned" is "never").
summary: Because password is writeOnly and its returned characteristic is never, a service provider leaves it out even when a client asks for it by name.
aliases:
  - writeOnly
  - attributes=password
  - returned never
  - password mutability
---
## What this requires

RFC 7643 Section 4.1.1: "The mutability of the password attribute is "writeOnly", indicating that the value MUST NOT be returned by a service provider in any form (the attribute characteristic "returned" is "never")."

The sentence ties the rule to two published characteristics. Section 7 defines the first: "Attribute values SHALL NOT be returned (e.g., because the value is a stored hash)." It says of the second, `never`: "The attribute is never returned." That is stronger than `request`, the setting for an attribute that stays out of a response until somebody asks for it. A client that names `password` in the `attributes` query parameter still does not get it. The service provider should publish the same two values in its User schema, so that a client can learn this without trying.

## Why it exists

The `attributes` parameter lets a client override what a response contains by default. Without a setting of `never`, an attribute hidden by default would be one query parameter away from anybody with read access. Publishing the characteristic also helps clients that work from the schema. A client that compares what it sent with what came back knows that a missing `password` is expected, and does not send it again on every run.

## What non-compliance looks like

A service provider hides `password` in ordinary responses and has a general routine that adds any attribute named in the request. `GET /Users/2819c223?attributes=password` is answered 200 with the stored hash. A different fault sits in the schema: the service provider lists `password` as `readWrite` with a `returned` value of `default`, and a client built from that schema reports a lost password after each update.

## How ProtocolSoup tests it

The User schema in `discovery.go` publishes `password` with a mutability of `writeOnly` and a `returned` value of `never`. When a request names attributes, `writeResource` in `handlers.go` has `apply` in `query.go` build the response, as `run` does for each entry of a query, and `apply` skips each attribute whose `returned` value is `never`. There is nothing behind that check to leak, because the store does not keep the password.

`TestPasswordIsNeverReturnedOrStored` creates a User with a password made up for the test. Three of its requests ask for the attribute by name: a GET with `attributes=password`, a query of `/Users` with the same parameter, and a POST to `/Users/.search` that lists `password` among its `attributes`. These, and the plain POST, GET, PUT and PATCH beside them, succeed with a body that contains neither the attribute name nor the value. `TestPublishedCharacteristicsAreTheOnesApplied` reads the User schema from `/Schemas` and asserts that `password` is `writeOnly` and `never`.

The captured passing exchange is `password-not-returned-on-request`. The conformance client, with an access token for the seeded SCIM client, retrieves a User it created with a password, a value made up for the capture, and asks for the password by name with the `attributes` query parameter. The service provider answers 200 with a representation that has no `password` attribute. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
