---
id: scimp-009
name: A created resource is answered with 201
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
    sections: ["3.3"]
assertion_text: >-
  When the service provider successfully creates the new resource, an HTTP
  response SHALL be returned with HTTP status code 201 (Created).
summary: A SCIM POST that creates a resource is answered with HTTP status code 201 (Created).
aliases:
  - 201 Created
  - SCIM create status code
  - POST /Users response
  - 200 instead of 201
---
## What this requires

RFC 7644 Section 3.3: "When the service provider successfully creates the new resource, an HTTP response SHALL be returned with HTTP status code 201 (Created)."

The rule covers a POST to a resource endpoint such as `/Users` or `/Groups`. It names one code. A 200, a 202 or a 204 does not meet it, even if the resource now exists. The sentences that follow say what else is in the response: a representation of the new resource, and its URI in the `Location` header and in `meta.location`.

## Why it exists

SCIM uses POST for more than creation. Table 1 says of it: "Depending on the endpoint, creates new resources, creates a search request, or MAY be used to bulk-modify resources." A query sent by POST is answered 200, and so is a bulk request. The status code tells the client that this POST made a resource, and that the URI in the response names something that exists now. The client can store that URI and its `id` without a second request to check. The code also separates creation from the refusal it most resembles, the 409 for a resource that conflicts with an existing one.

## What non-compliance looks like

A service provider creates the User and answers 200. A client that takes only 201 as success records a failure and sends the POST again. The second request meets the User the first one made and is answered 409 `uniqueness`, so the client reports an error for a User that was provisioned correctly. Another service provider answers 200 when a User with that `userName` already existed and was returned unchanged. The client cannot tell that from a creation, and takes over an account it did not make.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` calls `writeResource` with the status 201 once the store has created the User, and `handleCreateGroup` does the same for a Group. A request that fails a check or conflicts with an existing resource is answered through `WriteError` before that point, so 201 is sent only for a resource that was stored.

`TestCreatedUserIsDescribedByItsHeaders` sends a POST to `/scim/v2/Users` with a `userName`, an `externalId` and a `name`, and asserts the status 201. It goes on to retrieve the User at its `meta.location` and asserts 200 with the same representation, which shows that the 201 stood for a resource that exists.

The captured passing exchange is `created-with-201`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with POST, and the service provider answers with the status code 201 (Created). The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
