---
id: scimp-043
name: HTTP PUT is supported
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.5"]
assertion_text: >-
  Implementers MUST support HTTP PUT as specified in Section 4.3 of [RFC7231].
summary: A SCIM service provider has to support HTTP PUT on its resources, and a PUT replaces the attributes of a resource that already exists.
aliases:
  - SCIM PUT
  - replace a User
  - PUT /Users/{id}
  - full resource update
---
## What this requires

RFC 7644 Section 3.5: "Implementers MUST support HTTP PUT as specified in Section 4.3 of [RFC7231]." The sentence before it gives PUT its place: "Resources can be modified in whole or in part using HTTP PUT or HTTP PATCH, respectively."

Of the two methods, PUT is the one a client can count on. Section 3.5.2 calls PATCH "an OPTIONAL server function". A service provider therefore has to route PUT on each resource URI and apply it as Section 3.5.1 describes: "HTTP PUT is used to replace a resource's attributes." That section also says what the client gets back: "Unless otherwise specified, a successful PUT operation returns a 200 OK response code and the entire resource within the response body, enabling the client to correlate the client's and the service provider's views of the updated resource."

## Why it exists

A provisioning client has to be able to change what it created: a new title, a corrected address, an account set to inactive. If both modification methods were optional, a client could meet a service provider that takes neither, and its only way to change a User would be to delete it and create another, with a new `id` and none of the references to the old one. A required PUT gives every client one method that works everywhere, whatever the service provider says about PATCH.

## What non-compliance looks like

A client retrieves a User, changes the title and sends the whole representation back with PUT. The service provider answers 405 or 501, because it was built for clients that use PATCH. The client has no other required method to fall back on, so the User keeps its old title while the client's directory has the new one. In another form the service provider answers 200 and merges the body into the stored User without replacing anything the client left out, which is PATCH behaviour under the name of PUT.

## How ProtocolSoup tests it

`RegisterRoutes` in `plugin.go` routes PUT on `/Users/{id}` to `handleReplaceUser` and on `/Groups/{id}` to `handleReplaceGroup`, both in `handlers.go`. Each looks up the stored resource, checks an `If-Match` header when there is one, validates the body, stores it in place of the old attributes and answers 200 with the stored resource.

`TestReplacingAUserKeepsItsIdentityAndCreationTime` creates a User and replaces it with a PUT. It asserts 200, the same `id` and `meta.created` as before, `meta.version` of `W/"2"`, no `groups` although the body sent one, and `Content-Location` and `ETag` headers equal to `meta.location` and `meta.version`. It then sends a PUT with no `userName`, a required attribute, and asserts 400.

The captured passing exchange is `replaced-with-put`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It replaces a User it created with PUT, and the service provider answers 200 with the User as replaced. The token request and the requests that create and delete the User are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts, and no request a client sends is refused under it.
