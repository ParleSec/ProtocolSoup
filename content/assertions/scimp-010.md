---
id: scimp-010
name: The 201 response carries the created resource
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
    sections: ["3.3"]
assertion_text: >-
  The response body SHOULD contain the service provider's representation of
  the newly created resource.
summary: The body of a 201 response to a SCIM create holds the new resource as the service provider represents it.
aliases:
  - created resource in the response body
  - 201 response body
  - representation of the new User
  - POST /Users returns the User
---
## What this requires

RFC 7644 Section 3.3: "The response body SHOULD contain the service provider's representation of the newly created resource."

The representation is the service provider's and not the client's. It has the `id` that was issued, the `meta` that was assigned, and each attribute with the value that was stored. An attribute whose `returned` characteristic is `never`, such as `password`, stays out of it. The level is SHOULD, so a service provider that leaves the body out does not break a MUST. The next sentence of the section still asks for `meta.location` in the body.

## Why it exists

The RFC gives the reason itself: "Since the server is free to alter and/or ignore POSTed content, returning the full representation can be useful to the client, enabling it to correlate the client's and server's views of the new resource." A client sends its own `externalId` and gets back the service provider's `id` in the same document, so it can link the two records at once. It also sees which values were changed or dropped. Without the body, it has to send a GET to learn any of this, and until that GET is answered it holds a resource whose state it does not know.

## What non-compliance looks like

A service provider answers 201 with a `Location` header and an empty body. The client created the User with an email domain in upper case, and the service provider stored it in lower case. The client keeps its own spelling, finds a difference at its next reconciliation, and sends an update that changes nothing. A client that reads the `id` from the body finds none, and stores the User with no identifier for a later PATCH or DELETE. In a third case the service provider returns the request body as it came, with no `id` and no `meta`, which is not its representation at all.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` takes the User that `CreateUser` in the store returned, completes it with `describeUser`, which adds `meta.location`, the `displayName` of the User's manager and the User's `groups`, and passes it to `writeResource`. That function writes it as the JSON body of the 201 response. If the request names `attributes` or `excludedAttributes`, the body holds the selection the client asked for.

`TestCreatedUserIsDescribedByItsHeaders` creates a User and reads the `id` and the `meta` from the body of the 201 response. It then sends a GET to the User's `meta.location` and asserts that the body of the response is identical, byte for byte, to the body the creation returned. So the representation in the 201 is the one the service provider gives to anyone who asks later.

The captured passing exchange is `created-resource-in-the-body`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with POST. The body of the 201 response is the User as the service provider holds it, with the `userName` the client sent. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
