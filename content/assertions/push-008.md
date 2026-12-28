---
id: push-008
name: No reliance on retransmission after acknowledgement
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
normative_level: MUST NOT
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  The SET Recipient MUST NOT expect or depend on a SET Transmitter to
  retransmit a SET or otherwise make a SET available to the SET Recipient once
  the SET Recipient acknowledges that it was received successfully.
summary: A SET Recipient keeps what it needs of a SET it has acknowledged, because the Transmitter owes it no second copy.
aliases:
  - retransmission after acknowledgement
  - SET retention
  - acknowledged SET
  - replay of delivered SETs
---
## What this requires

RFC 8935 Section 2: "The SET Recipient MUST NOT expect or depend on a SET Transmitter to retransmit a SET or otherwise make a SET available to the SET Recipient once the SET Recipient acknowledges that it was received successfully."

After its 202, the Recipient's copy of the SET is the only one it may count on. It cannot plan to fetch the SET again, wait for it to be pushed again, or ask the Transmitter to replay a period of time. The same section says where the duty to keep the SET lies: "The SET Recipient persists the SET in a way that is sufficient to meet the SET Recipient's own reliability requirements."

## Why it exists

The acknowledgement is the point at which responsibility for the SET passes from the Transmitter to the Recipient. The rule lets a Transmitter delete a SET as soon as it is acknowledged and keep no history for its Recipients. Poll delivery states the Transmitter's side of the same bargain in RFC 8936 Section 2.2: "Once a SET has been acknowledged, the SET Transmitter is released from any obligation to retain the SET." A Recipient built on the opposite assumption has no source to recover from.

## What non-compliance looks like

A Recipient answers 202 and keeps the SET in memory until a worker has acted on it. Its recovery plan after a crash is that the Transmitter will send recent events again. The Transmitter deleted them when they were acknowledged, so every SET acknowledged and not yet acted on at the time of the crash is lost: sessions that should have ended stay open.

## How ProtocolSoup tests it

The built-in receiver stores a validated SET in a table of its own (`PersistReceivedSET` in `storage.go`) before `handlePush` in `receiver_service.go` answers, and acts from that store. When it starts, `ActOnStoredSETs` acts on every SET it had stored and not acted on. The Transmitter gives it nothing to fall back on: on a 202, `deliverEvent` in `transmitter.go` calls `release`, which deletes the SET from the Transmitter's store.

`TestReceiverActsOnTheSETsItStoredAndHadNotActedOn` stores a SET as a receiver that stopped after answering would have left it, starts a new `ReceiverService` on the same store and calls `ActOnStoredSETs`. It asserts that the receiver recorded response actions for the SET with no second delivery, that nothing is left pending, and that a second call acts on nothing. `TestPushedSETIsNotKeptOnceTheRecipientAcceptsIt` fires a RISC account-disabled event in a session, asserts that the Looking Glass session shows `Transmitter: push delivery succeeded` once for the SET, and asserts that the Transmitter's store then holds no SET at all.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the tests above show both sides.
