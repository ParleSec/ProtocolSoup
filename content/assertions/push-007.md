---
id: push-007
name: Retransmitted SET answered as its first delivery was
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - receiver
patterns:
  - push-based
  - back-channel
problem_domains:
  - security-events
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  The SET Transmitter MAY transmit the same SET to the SET Recipient multiple
  times, regardless of the response from the SET Recipient. The SET Recipient
  MUST respond as it would if the SET had not been previously received by the
  SET Recipient.
summary: A SET Recipient gives a retransmitted SET the same response it would give a SET it had never seen.
aliases:
  - duplicate SET
  - retransmitted SET
  - idempotent push delivery
  - jti replay
---
## What this requires

RFC 8935 Section 2: "The SET Transmitter MAY transmit the same SET to the SET Recipient multiple times, regardless of the response from the SET Recipient. The SET Recipient MUST respond as it would if the SET had not been previously received by the SET Recipient."

A valid SET is answered 202 every time it arrives. An invalid SET gets the same error every time. There is no response that means the Recipient already has it. The sentence governs the response only. What the Recipient does with a second copy is its own affair, and RFC 8417 Section 2.2 gives it the means to notice one: the `jti` "MAY be used by clients to track whether a particular SET has already been received".

## Why it exists

A Transmitter cannot always tell whether a push arrived. RFC 8935 Section 4: "The SET Transmitter may be unaware of whether or not a SET has been delivered to a SET Recipient. For example, a network interruption could prevent the SET Transmitter from receiving the success response". Sending again is its only way to find out, and that works only if the answer to the second copy is the answer it missed. A Recipient that answered a duplicate with an error would turn a lost acknowledgement into a reported failure.

## What non-compliance looks like

A Recipient keeps the identifiers it has seen and answers a second delivery with 409, or with 400 and an error code of its own for duplicates. The Transmitter, which pushed again because the first 202 never reached it, now records the SET as refused. A Recipient that answers 202 both times and also acts both times follows the sentence, and its users see sessions ended twice or two notifications for one event.

## How ProtocolSoup tests it

Every delivery goes through the whole of `validateAndStoreSET` in `receiver_service.go`, a retransmission included. `PersistReceivedSET` in `storage.go` inserts the SET under its `jti` and reports `repeated` when a row with that `jti` is already there. The receiver then returns success with nothing to act on, `handlePush` answers 202 as before, and the Looking Glass session shows `Receiver: SET received again, answered as its first delivery was`. A SET that fails a check is never stored, so its `jti` is not remembered.

`TestRetransmittedSETIsAnsweredAsItsFirstDeliveryWas` pushes a SET, asserts 202 and that response actions were recorded, then pushes it twice more. It asserts 202 with no error code both times, the same number of response actions and received SETs as before, and two Looking Glass events with that title annotated with RFC 8935 Section 2, each carrying the SET's `jti` and, in `first_received_at`, a time that has passed. It then pushes a SET for another audience twice and asserts 400 `invalid_audience` both times. Last, it pushes a valid SET with the `jti` the refused SET carried, and asserts 202 and that the receiver acted on it.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows the repeated responses.
