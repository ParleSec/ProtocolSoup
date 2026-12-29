---
id: scims-070
name: A writeOnly attribute value is not returned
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
normative_level: SHALL NOT
normative_anchors:
  - rfc: RFC 7643
    sections: ["7"]
assertion_text: >-
  writeOnly The attribute MAY be updated at any time. Attribute values SHALL
  NOT be returned (e.g., because the value is a stored hash).
summary: A service provider accepts a value for a writeOnly attribute such as password and never puts it in a response.
aliases:
  - writeOnly
  - password not returned
  - returned never
  - attributes=password
---
## What this requires

RFC 7643 Section 7 defines the keyword: "writeOnly The attribute MAY be updated at any time. Attribute values SHALL NOT be returned (e.g., because the value is a stored hash)." A note follows: "An attribute with a mutability of "writeOnly" usually also has a returned setting of "never"."

In the core schemas the attribute concerned is `password`. Section 4.1.1 is explicit about it: "The cleartext value or the hashed value of a password SHALL NOT be returnable by a service provider." The rule covers every response that carries a User: the 201 to a POST, the 200 to a PUT or a PATCH, a GET, and each resource in a query result. A client that names the attribute in the `attributes` parameter does not get it either.

## Why it exists

A SCIM response usually repeats the resource the client sent, and it is read by more parties than the request was. A second client with permission to read Users, a log of response bodies and a cache all see it. A password in a response turns read access to a directory into the means to sign in as its Users. A hash is no safer to return, because it can be attacked offline, and so the RFC excludes both forms.

## What non-compliance looks like

A client sends `POST /Users` with a `password`, and the service provider echoes the stored representation in the 201 with `password` in it. A quieter form leaves the attribute out by default and returns it for `GET /Users?attributes=password`, so one query collects the value for every User. Another returns the member with a mask or an empty string. The client may then write that text back with its next PUT as the User's new password.

## How ProtocolSoup tests it

`getUserSchema` in `discovery.go` publishes `password` with the mutability `writeOnly` and the `returned` value `never`. This service provider keeps no password value at all, so there is none to return. `CreateUser` and `UpdateUser` in `storage.go` clear it before they store and return the User, and `handlePatchUser` in `handlers.go` clears it from the result of a PATCH.

`TestPasswordIsNeverReturnedOrStored` creates a User with a password made up for the test and collects seven responses: the POST, a GET, a GET with `attributes=password`, a GET query and a POST query that both ask for `password`, a PUT that sends the password again, and a PATCH that replaces it. It asserts that each succeeds and that no body contains a `password` member or the value. `TestPublishedCharacteristicsAreTheOnesApplied` reads the User schema from `/Schemas` and asserts `writeOnly` and `never` for `password`.

The captured passing exchange is `write-only-value-not-returned`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, replaces a User it created with a PUT whose body carries a `password`, a value made up for the capture. The service provider answers 200 with a User that has no `password` attribute. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange, because the requirement is about what the service provider returns and no client request is refused under it.
