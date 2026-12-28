---
id: poll-001
name: maxEvents 0 for an acknowledge-only poll
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - transmitter
  - receiver
patterns:
  - polling
problem_domains:
  - security-events
related_concepts:
  - jwt
normative_level: MAY
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.2"]
assertion_text: >-
  A value of "0" MAY be used by SET Recipients that would like to perform an
  acknowledge-only request.
summary: A SET Recipient may send maxEvents 0 to acknowledge SETs without receiving more, and the SET Transmitter records the acknowledgement and returns none.
aliases:
  - maxEvents
  - acknowledge-only request
  - ack
  - poll acknowledgement
---
## What this requires

RFC 8936 Section 2.2 defines `maxEvents` as "An OPTIONAL integer value indicating the maximum number of unacknowledged SETs to be returned", and gives one value a meaning of its own: "A value of "0" MAY be used by SET Recipients that would like to perform an acknowledge-only request. This enables the Recipient to use separate HTTP requests for acknowledgement and reception of SETs."

The permission is the SET Recipient's. What it asks of the SET Transmitter is to treat zero as a limit and not as an absent value: the `ack` and `setErrs` members of the request are taken in, and the `sets` object of the response is empty. Section 2.4.2 adds a point that is easy to miss. Zero does not make the request return at once: "If the poll needs to return immediately, then "returnImmediately" MUST also be present with the value "true"."

## Why it exists

Section 2.4.2 gives the use: "This variation might be used, for instance, when a SET Recipient needs to acknowledge received SETs independently (e.g., on separate threads) from the process of receiving SETs." Without it, a Recipient that acknowledges promptly would be handed the next batch before it is ready for it.

## What non-compliance looks like

A SET Transmitter reads `maxEvents` 0 as no limit, or as a missing parameter, and returns SETs in the response to an acknowledge-only request. The Recipient's acknowledging thread does not read them, and they come back in later polls as unacknowledged. Another fault is a 400 for the value 0.

## How ProtocolSoup tests it

`handlePoll` in `handlers.go` decodes `maxEvents` into a pointer, so that 0 is distinct from an absent member, which places no limit on the number of SETs returned. It calls `RecordPollAcknowledgements` in `transmitter.go` first: every SET named in `ack` or `setErrs` that is held for the stream stops being held. `GetPendingEventsForPoll` then returns an empty map for a limit of 0, and the response is 200 with an empty `sets` object. Its `moreAvailable` is true while the stream still holds a SET the request did not acknowledge. Unless `returnImmediately` is true the request is still held open as a long poll before it is answered. The stream lab is the SET Recipient that uses the permission: `acknowledgementRequest` in `frontend/src/lookingglass/ssf/receiver.ts` builds a poll with `ack` or `setErrs`, `maxEvents` 0 and `returnImmediately` true.

`TestPollSetsAndAcks` sets a session's stream to poll delivery and fires a RISC account-disabled event. It polls twice and asserts that both responses carry the unacknowledged SETs. It then sends `ack` with every `jti`, `maxEvents` 0 and `returnImmediately` true, and asserts 200 with no SET in the response. A last poll is asserted to return no SET, which shows the acknowledgement was recorded.

The captured passing exchange, `acknowledge-only-poll`, has the conformance client act as an Event Receiver. It asks the Transmitter to verify a poll stream it created and polls: the response carries one SET. It polls again with that SET's `jti` in `ack`, `maxEvents` 0 and `returnImmediately` true, and the response carries an empty `sets` object. A third poll carries no SET either. There is no failing exchange: the requirement says what the Transmitter accepts, and no request a Receiver sends is refused under it.
