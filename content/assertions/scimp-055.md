---
id: scimp-055
name: A PATCH request is atomic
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
    sections: ["3.5.2"]
assertion_text: >-
  A PATCH request, regardless of the number of operations, SHALL be treated as
  atomic. If a single operation encounters an error condition, the original
  SCIM resource MUST be restored, and a failure status SHALL be returned.
summary: The operations of a PATCH request all take effect or none do. If one fails, the resource stays as it was and the client gets an error.
aliases:
  - atomic PATCH
  - partial PATCH failure
  - PATCH rollback
  - multiple Operations
---
## What this requires

RFC 7644 Section 3.5.2: "A PATCH request, regardless of the number of operations, SHALL be treated as atomic. If a single operation encounters an error condition, the original SCIM resource MUST be restored, and a failure status SHALL be returned."

Operations run in order, each on the result of the one before, and "Evaluation continues until all operations are successfully applied or until an error condition is encountered." When one fails, the ones that ran before it must leave no trace. The service provider can undo them or, more simply, work on a copy and store it only at the end. The response is an error for the whole request.

## Why it exists

A client often sends changes that belong together, such as a new department and the manager that goes with it. If the first were kept and the second lost, the User would be in a state neither the client nor anyone else asked for. The client could not simply repeat the request either, because an operation that ran once may not mean the same the second time. With an atomic request the client knows the state after a failure: it is the state before. It can correct the faulty operation and send everything again.

## What non-compliance looks like

A PATCH has two operations. The first replaces the title. The second replaces the value of an email of a type the User does not have, and fails. The service provider wrote the title to its store as soon as it had processed the first operation, and answers 400. The client takes the 400 to mean that nothing changed and keeps the old title in its own records. The two sides now disagree, and nothing in the response shows it.

## How ProtocolSoup tests it

`patchResource` in `handlers.go` decodes a copy of the stored resource, and `applyPatch` in `patch.go` changes that copy. At the first error it stops, and `handlePatchUser` or `handlePatchGroup` answers with the error without having written anything. The result is checked as a whole and stored once, by a single call to `UpdateUser` or `UpdateGroup`.

`TestPatchIsAtomic` retrieves a User and sends a PATCH with two operations. The first replaces `displayName`. The second replaces the value of an email of the type `pager`, which the User does not have. The test asserts 400 with the `scimType` `noTarget`, retrieves the User again and asserts that the whole representation, `meta` included, equals the first one.

The captured passing exchange is `every-operation-applied`. The conformance client sends a PATCH with two operations to a User it created: one replaces the title, the other the `nickName`. The service provider answers 200 with a User that has both changes. The captured failing exchange is `no-operation-applied`. The first operation replaces the title, and the second replaces the value of an email of a type the User does not have. The service provider answers 400 for the second operation. The client then retrieves the User, and the title is as it was: the first operation was not kept. In both, the token request and the requests that create and delete the User are not recorded.
