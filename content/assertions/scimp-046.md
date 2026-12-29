---
id: scimp-046
name: PUT replaces the values of readWrite attributes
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5.1"]
assertion_text: >-
  readWrite, writeOnly Any values provided SHALL replace the existing
  attribute values.
summary: The values a PUT gives for readWrite and writeOnly attributes take the place of the values the resource had.
aliases:
  - PUT replace semantics
  - omitted attributes in PUT
  - clear an attribute with null
  - readWrite
  - writeOnly
---
## What this requires

RFC 7644 Section 3.5.1 says that on a PUT "The server will apply attribute-by-attribute replacements according to the following attribute mutability rules:" and gives this one for the mutabilities `readWrite` and `writeOnly`: "readWrite, writeOnly Any values provided SHALL replace the existing attribute values."

A value in the body takes the place of the stored one. For a multi-valued attribute the array sent becomes the whole set of values, and nothing is merged. What happens to a `readWrite` attribute the body leaves out is the service provider's choice: "The service provider MAY assume that any existing values are to be cleared, or the service provider MAY assign a default value to the final resource representation." A client that wants to be sure says so: "Clients that want to override a server's defaults MAY specify "null" for a single-valued attribute, or an empty array "[]" for a multi-valued attribute, to clear all values."

## Why it exists

A client that sends a PUT has stated what it wants the attributes to be. If the service provider merged the body with the stored resource, the client could add values and never take one away. An old phone number or a withdrawn role would stay for good, and the client would have a 200 that says its version was accepted.

## What non-compliance looks like

A User has two `emails`. The client sends a PUT with one. The service provider answers 200 with both, because it appended the array to the stored values. The client records the update as done, and the address it meant to withdraw still receives mail. Or the client sends `"title": null`, the service provider treats the null as an attribute left out, and the old title stays.

## How ProtocolSoup tests it

`handleReplaceUser` and `handleReplaceGroup` in `handlers.go` decode the body into a new resource and store that in place of the old one. The attributes given have the values given, and a `readWrite` attribute that is left out is cleared. The one `writeOnly` attribute of the User schema is `password`. This service provider drops its value on input and never stores it, so a PUT has no password to replace. `ServiceProviderConfig` gives `changePassword.supported` as `false`.

`TestNullAndEmptyArrayAreUnassigned` creates a User with a title and a phone number, then sends a PUT with `title` null and `phoneNumbers` an empty array. It asserts 200, neither attribute in the response, and no match for the User with the filters `title pr` and `phoneNumbers pr`. `TestReplacingAUserKeepsItsIdentityAndCreationTime` sends a PUT with a new `displayName` and asserts 200 and the attributes a PUT leaves alone. `TestReplaceTakesTheNewValuesAndIgnoresMeta` checks the values. It creates a User with a `displayName`, a `title` and one email, then sends a PUT with another `displayName`, another email and no `title`. It asserts 200, the new `displayName`, the new email as the only one, and no `title`.

The captured passing exchange is `put-replaces-values`. The conformance client created a User with the title Before and a `nickName`. It sends a PUT whose body gives the title After and no `nickName`. The User the service provider returns has the title After and no `nickName`. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider does, and no request a client sends is refused under it.
