---
id: poll-003
name: Empty sets object when no SET is outstanding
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
    sections: ["2.3"]
assertion_text: >-
  sets A JSON object containing zero or more SETs being returned. Each member
  name is the "jti" of a SET to be delivered, and its value is a JSON string
  representing the corresponding SET. If there are no outstanding SETs to be
  transmitted, the JSON object SHALL be empty.
summary: A poll response always carries a sets object, and when the SET Transmitter has no SET outstanding the object is empty.
aliases:
  - sets
  - empty poll response
  - no SETs available
  - poll response body
---
## What this requires

RFC 8936 Section 2.3 defines the first member of a poll response: "sets A JSON object containing zero or more SETs being returned. Each member name is the "jti" of a SET to be delivered, and its value is a JSON string representing the corresponding SET. If there are no outstanding SETs to be transmitted, the JSON object SHALL be empty."

When there is nothing to send, the body still has a `sets` member, and its value is an object with no members. It is not left out, not `null`, and not an empty array. The section also says which SETs count as outstanding: "Note that both SETs being transmitted for the first time and SETs that are being retransmitted after not having been acknowledged are communicated here."

## Why it exists

One shape for every response lets a SET Recipient read `sets` and walk its members without a special case for the empty poll. It also separates the answer that says there is nothing from a response that went wrong on the way. Section 2.5 shows the empty form in its example of a response "which indicates that no new SETs or unacknowledged SETs are available".

## What non-compliance looks like

A SET Transmitter answers an empty poll with a body that has no `sets` member, with `sets` set to `null` or to an empty array, or with 204 and no body. A Recipient that iterates over the members of `sets` fails on the missing or null value. With long polling an empty answer after a timeout is the ordinary outcome of a quiet stream, so the fault shows on most requests.

## How ProtocolSoup tests it

`PollResponse` in `receiver.go` declares `Sets` as a map with the JSON name `sets` and no option to omit it, and `GetPendingEventsForPoll` in `transmitter.go` always returns a map that is not nil. `handlePoll` in `handlers.go` therefore writes `sets` as an empty JSON object whenever no SET is returned: when the Transmitter holds none for the stream, when the request's `maxEvents` is 0, and when the stream is paused or disabled.

`TestOIDFCAEPInteropPollModuleLocal` runs a Receiver with an OAuth access token through stream creation, a verification request and a series of polls. It reads every poll response through a helper that fails the test when `sets` is missing or null. Its last acknowledging poll, which names every SET still outstanding in `ack`, is asserted to return a `sets` object with no members. `TestPollSetsAndAcks` asserts that an acknowledge-only request, and a poll made after every SET was acknowledged, return no SET.

The captured passing exchange, `empty-sets-object`, has the conformance client act as an Event Receiver. It polls a stream it created, for which the Transmitter holds no SET, with `returnImmediately` true. The response is checked to carry `sets` as a JSON object with no members, and the scenario fails when the member is absent. There is no failing exchange: the requirement says what the Transmitter sends, and no request a Receiver sends is refused under it.
