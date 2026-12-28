---
id: poll-005
name: sets member in every poll response
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - transmitter
patterns:
  - polling
problem_domains:
  - security-events
related_concepts:
  - jwt
normative_level: SHALL
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.5"]
assertion_text: >-
  As described in Section 2.3, a JSON document is returned containing members
  including "sets", which SHALL contain zero or more SETs.
summary: Every successful poll response is a JSON document with a sets member that holds the SETs being delivered, each named by its jti.
aliases:
  - sets
  - poll response
  - jti member name
  - moreAvailable
---
## What this requires

RFC 8936 Section 2.5 describes the answer to a valid poll request: "As described in Section 2.3, a JSON document is returned containing members including "sets", which SHALL contain zero or more SETs."

Section 2.3 gives the member its form. It is a JSON object, not an array, and "Each member name is the "jti" of a SET to be delivered, and its value is a JSON string representing the corresponding SET." The count may be zero, but the member is in every response. The document can carry a second member, `moreAvailable`, and the section fixes the media type: "When making a response, the HTTP "Content-Type" header field is set to "application/json"."

## Why it exists

Poll delivery is batch delivery: Section 2 says "zero or more SETs are delivered in a JSON [RFC8259] document to a SET Recipient in response to an HTTP POST request". The batch needs a container, and naming each SET by its `jti` gives the SET Recipient the handle it must send back. Section 2.2 defines `ack` as an array "whose values are the "jti" [RFC7519] values of successfully received SETs that are being acknowledged", and `setErrs` as an object "whose keys are the "jti" values of invalid SETs received". A Recipient can therefore report a SET it could not even parse, because the name comes from the response document and not from inside the SET.

## What non-compliance looks like

A SET Transmitter returns the SETs as an array, or under another member name. Or it names the members by position or by an internal identifier that is not the SET's `jti`: the Recipient acknowledges names the Transmitter does not recognise, and the same SETs are returned on every poll.

## How ProtocolSoup tests it

`GenerateEvent` in `transmitter.go` gives each event one identifier and passes it to the encoder as the SET's `jti`. `GetPendingEventsForPoll` builds a map from that identifier to the SET's compact serialisation for the SETs held for the stream, and `handlePoll` in `handlers.go` writes the map as `sets`, with `moreAvailable`, in a 200 response whose Content-Type is `application/json`.

`TestPollSetsAndAcks` fires an event on a poll stream, polls, and asserts that `sets` has at least one member and that each value is a compact JWT of three parts. `TestOIDFCAEPInteropPollModuleLocal` polls after a verification request and again after three CAEP events. For every member of `sets` it validates the SET and asserts that the member name equals the SET's `jti` claim.

The captured passing exchange, `sets-member`, has the conformance client act as an Event Receiver. It asks the Transmitter to verify a poll stream it created and polls. The JSON document of the 200 response is checked to carry `sets` with one member, and the `jti` claim of that SET is checked to equal the member's name. There is no failing exchange: the requirement says what the Transmitter sends, and no request a Receiver sends is refused under it.
