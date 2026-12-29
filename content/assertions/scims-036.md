---
id: scims-036
name: A password is not returnable in any form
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
    sections: ["4.1.1"]
assertion_text: >-
  The cleartext value or the hashed value of a password SHALL NOT be
  returnable by a service provider.
summary: A SCIM service provider never returns a User's password, neither in cleartext nor as a hash.
aliases:
  - password attribute
  - password hash in response
  - read back password
  - returned never
---
## What this requires

RFC 7643 Section 4.1.1, on `password`: "The cleartext value or the hashed value of a password SHALL NOT be returnable by a service provider."

A client can send a password and can never read one. The rule covers every response that carries a User: the 201 that answers the creation, the result of a PUT or a PATCH, a GET, and each entry of a query. A hash is excluded by name, so replacing the cleartext with a digest before returning it does not help. Storage has rules of its own. Section 4.1.1 adds "If a service provider holds the value locally, the value SHOULD be hashed.", and Section 9.2 says "password values MUST NOT be stored in cleartext form."

## Why it exists

Access to read a directory is given far more widely than access to people's accounts. If a User representation carried the password, every client with permission to read Users could sign in as them, and each log, cache and export of a response would hold credentials. A hash moves the problem without solving it: whoever reads it can test guesses offline, with no rate limit and no trace at the service provider. Section 9.2 calls such attributes ones that are "of an extremely sensitive nature and require special handling when transmitted or stored".

## What non-compliance looks like

A service provider answers `POST /Users` with 201 and echoes the body it received, `password` included. The client logs its responses for support, and the password of every new User is now in a log file. Another service provider clears the attribute from GET responses and overlooks the query endpoint, where a listing of all Users returns a `password` member with a hash in each.

## How ProtocolSoup tests it

This service provider keeps no password. `CreateUser` and `UpdateUser` in `storage.go` clear the attribute on the copy they store and return, so the handlers in `handlers.go` have nothing to send back. `handlePatchUser` clears it from the result of a PATCH too. In `resources.go` the `password` member is left out of the JSON when it is empty.

`TestPasswordIsNeverReturnedOrStored` creates a User with a password made up for the test and looks at seven responses: the POST, a GET, a GET with `attributes=password`, a filtered query that asks for the attribute, a query sent to `/.search`, a PUT and a PATCH that each send the password again. Each has to succeed, and neither the attribute name nor the value may appear in the body. The test then reads every file in the store's directory and fails if one contains the value. `TestClientCannotSetReadOnlyAttributes` posts a User with a password among other attributes and asserts that the 201 response does not contain the word `password`.

The captured passing exchange is `password-not-in-the-response`. The conformance client, with an access token for the seeded SCIM client, creates a User with POST. The body carries a password, a value made up for the capture. The service provider answers 201, and the User it returns has no `password` attribute. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
