---
id: scimp-097
name: Requests and responses are JSON in UTF-8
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
    sections: ["3.8"]
assertion_text: >-
  Servers MUST accept requests and be able to return JSON-structured responses
  using UTF-8 encoding [RFC3629]. UTF-8 SHALL be the default encoding format.
summary: A SCIM service provider accepts and returns JSON in UTF-8, and UTF-8 is the default encoding.
aliases:
  - SCIM character encoding
  - UTF-8
  - non-ASCII displayName
  - application/scim+json charset
---
## What this requires

RFC 7644 Section 3.8: "Servers MUST accept requests and be able to return JSON-structured responses using UTF-8 encoding [RFC3629]. UTF-8 SHALL be the default encoding format."

A service provider reads a JSON body as UTF-8 when the request says nothing about encoding, and it can answer in UTF-8. The characters a client sends have to come back as the same characters, whether they were written directly or as JSON escapes. A client that wants something else has to say so: "Clients using other encodings MUST specify the format in which the data is submitted via an HTTP "Content-Type" header as specified in Section 3.1.1.5 of [RFC7231]".

## Why it exists

Names are the substance of a directory, and many of them are not ASCII. If the two sides disagree about encoding, the bytes of a name are read as other characters and stored that way. The damage spreads through matching: a filter on `name.familyName` no longer finds the person, so a client that looks before it creates will create a duplicate. A fixed default means that neither side has to negotiate or guess.

## What non-compliance looks like

A client creates a User with the `displayName` Zoë. The service provider reads the body as Latin-1 and stores ZoÃ«. The client's next comparison finds a difference, sends an update, and gets the damaged value back again, on every run. Another service provider replaces each character outside ASCII with a question mark and answers 201, and the original name is lost.

## How ProtocolSoup tests it

The handlers in `handlers.go`, such as `handleCreateUser`, read the body and decode it with Go's `encoding/json`, which takes JSON text as UTF-8. `writeResource` encodes the response with the same package, which writes UTF-8, and labels it `application/scim+json` with no `charset` parameter.

`TestUTF8IsAcceptedAndReturned` creates a User whose `displayName` mixes Latin letters with diacritics, Japanese and Greek characters and an emoji. It asserts 201, the same `displayName` in the response, a body that is valid UTF-8, and the Content-Type `application/scim+json`. It then sends a filter on `name.familyName` with the value `åström`, which must find the User whose name was sent as `Åström`. Last, it creates a User whose `displayName` is written with a JSON escape for the letter ë and asserts that the value returned is Zoë.

The captured passing exchange is `utf-8-accepted-and-returned`. The conformance client, acting as a provisioning client with an access token for the seeded SCIM client, creates a User with POST. The body is JSON in UTF-8, and its `displayName` holds letters outside ASCII. The service provider answers 201 and returns the `displayName` as it was sent. The token request and the requests that delete what the client created are not recorded, and the access token is revoked afterwards. There is no captured failing exchange, because the requirement is about what the service provider accepts, and no request a client sends is refused under it.
