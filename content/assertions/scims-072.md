---
id: scims-072
name: A password is not stored in cleartext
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
    sections: ["9.2"]
assertion_text: >-
  While the SCIM protocol uses cleartext passwords for value assignment and
  equality-testing purposes, password values MUST NOT be stored in cleartext
  form.
summary: A service provider never stores a password in cleartext; this one drops the value before the User is stored.
aliases:
  - password storage
  - cleartext password
  - hashed password
  - RFC 7643 Section 9.2
---
## What this requires

RFC 7643 Section 9.2: "While the SCIM protocol uses cleartext passwords for value assignment and equality-testing purposes, password values MUST NOT be stored in cleartext form."

SCIM lets a client set a User's `password`, and the value travels in the request body as it is. The service provider may use it and may not write it down in that form. Section 4.1.1 says what to do when the value is kept: "If a service provider holds the value locally, the value SHOULD be hashed." It covers short-lived copies too. If the value is "temporarily persisted for a period of time (e.g., because of a workflow) before provisioning, then the value MUST be protected by some method, such as encryption". So the rule reaches queues and work files as well as the main store. A service provider that keeps no value at all also meets it, and this one takes that course.

## Why it exists

Section 9.2 opens with the reason: "Passwords and other attributes related to security credentials are of an extremely sensitive nature and require special handling when transmitted or stored." A provisioning client may set passwords for a whole directory through one endpoint. A service provider that saved the request bodies would hold a list of working credentials, and one lost backup or one read of the store would expose every User in it. People reuse passwords, so the harm would not end at that service provider.

## What non-compliance looks like

A service provider stores the JSON of each User as it arrived. The response leaves `password` out, so nothing on the wire looks wrong, and the value sits in the database, in its write-ahead log and in every backup. Another hashes the value in the main table and also writes the whole request body to an event log or a retry queue. In both cases a client sees a correct 201 and cannot detect the fault.

## How ProtocolSoup tests it

This service provider does not keep the value at all. It drops the `password` attribute from a request before the User is stored. `CreateUser` and `UpdateUser` in `storage.go` clear `Password` on the copy of the User they write, and `handlePatchUser` in `handlers.go` clears it from the result of a PATCH before it calls `UpdateUser`. There is no hash either, so a password cannot be checked or changed here, and the `ServiceProviderConfig` says so with `changePassword` `supported` false.

`TestPasswordIsNeverReturnedOrStored` sends a password made up for the test with POST, with PUT and with a PATCH that replaces it. It then reads every file in the directory the service provider stores its data in, and fails if any of them contains the value. It also fails if the directory is empty, so the check cannot pass for want of a store. The same test asserts that the POST, PUT and PATCH responses, two GET responses and two query responses do not contain the value or a `password` member.

There is no captured exchange. What a service provider stores appears in no message, so a recording of requests and responses could show neither conformance nor a violation. The self-test described above looks at the store itself.
