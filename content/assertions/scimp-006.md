---
id: scimp-006
name: A response shows the resource as the service provider holds it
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
    sections: ["3.1"]
assertion_text: >-
  SCIM responses SHALL reflect resource state as interpreted by the SCIM
  service provider.
summary: A SCIM response shows the resource as the service provider holds it, which can differ from what the client sent.
aliases:
  - response differs from request
  - canonicalized email domain
  - service provider state
  - id issued by the service provider
---
## What this requires

RFC 7644 Section 3.1: "SCIM responses SHALL reflect resource state as interpreted by the SCIM service provider."

The sentence before it is the client's half of the rule: "Similarly, a SCIM client SHOULD NOT expect a service provider to return SCIM resources with exactly the same schema and values as submitted." A service provider may drop an attribute, assign a default or put a value into its canonical form. Whatever it does, the representation it returns has to show the result, not the request. A client reads the response and takes its values as the state of the resource.

## Why it exists

The two sides may not share a schema: "A SCIM service provider interprets a request in the context of its own schema (which may be different from the client's schema) and following the defined processing rules for each request." So the client cannot work out the stored state from its own request. The response is where it finds out. If the response repeated the request, the client would record values the service provider does not hold, and its next comparison or filter would be made against the wrong ones. Section 3.3 gives the same reason for returning a created resource: it enables the client "to correlate the client's and server's views of the new resource".

## What non-compliance looks like

A client creates a User with `"id":"chosen-by-the-client"` in the body. The service provider stores the User under an `id` of its own but copies the request into the response. The client keeps the `id` it chose, sends `GET /Users/chosen-by-the-client`, and is answered 404. In a quieter case, the service provider ignores an attribute and still shows it in the 201 response. The client marks it as provisioned, and the next GET comes back without it.

## How ProtocolSoup tests it

`handleCreateUser` in `handlers.go` writes the User that the store returned, not the one it decoded from the request. Before that, `checkUser` puts values into canonical form, with `canonicalizeEmails` in `values.go` lower-casing the domain of each email address, and `CreateUser` in `storage.go` issues the `id` and the `meta`. Names taken from another User follow the same rule. `describeUser` in `handlers.go` gives a `manager.displayName` from the manager's own User, and `checkGroup` sets each Group member's `display` to the `displayName` of the member User, whatever the client sent.

`TestEmailDomainIsCanonicalized` creates a User with the email `BJensen@EXAMPLE.COM` and asserts 201 with the value `BJensen@example.com`: the domain in lower case, the local part as sent. `TestClientCannotSetReadOnlyAttributes` creates a User whose body carries an `id`, a `meta` and a `groups` value. It asserts 201, an `id` other than the client's, a `meta` with the service provider's `resourceType`, times, `version` and `location`, and no `groups`. `TestReadOnlySubAttributesAreIgnored` sends a `manager.displayName` and a Group member's `display` that the client made up. It asserts that the responses to the POST, the PUT, a PATCH and a later GET all show the `displayName` of the User referred to.

The captured passing exchange is `response-shows-the-provider-state`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It creates a User with POST. The body carries an `id` the client chose and an email with an upper-case domain. The User the service provider returns is the resource as it holds it: an `id` it issued, the domain in lower case, and a `meta`. The token request and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider returns, and no request a client sends is refused under it.
