---
id: push-004
name: Response returned once the SET is validated and persisted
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  Once the SET has been validated and persisted, the SET Recipient SHOULD
  immediately return a response indicating that the SET was successfully
  delivered.
summary: A SET Recipient answers a pushed SET as soon as it has validated and stored it, and not before it has stored it.
aliases:
  - push acknowledgement timing
  - persist before acknowledge
  - SET persistence
  - 202 after storing
---
## What this requires

RFC 8935 Section 2: "Once the SET has been validated and persisted, the SET Recipient SHOULD immediately return a response indicating that the SET was successfully delivered." The sentence orders three things: validate, persist, respond. The response is the 202 of Section 2.2.

The sentence before it says what persisting means: "The SET Recipient persists the SET in a way that is sufficient to meet the SET Recipient's own reliability requirements." The RFC leaves the method open, "The level and method of retention of SETs by SET Recipients is out of scope of this specification", and fixes only the order.

## Why it exists

The response hands the SET over. After it, RFC 8935 Section 2 says the Recipient "MUST NOT expect or depend on a SET Transmitter to retransmit a SET or otherwise make a SET available to the SET Recipient once the SET Recipient acknowledges that it was received successfully." A Recipient that answers before it has stored the SET holds the only copy in memory at the moment the Transmitter becomes free to delete its own. The word "immediately" covers the other side: the same paragraph wants delivery kept short "to minimize the time the SET Transmitter is waiting for a response".

## What non-compliance looks like

A Recipient answers 202 when it has read the body, and queues the SET in memory for a worker. It restarts before the worker runs. The Transmitter has its acknowledgement and no longer holds the SET, so a session revocation is gone and neither side records an error. The opposite fault is a Recipient that stores the SET and then holds the response while it does everything the SET calls for.

## How ProtocolSoup tests it

`validateAndStoreSET` in `receiver_service.go` writes a SET that passed every check to the receiver's store with `PersistReceivedSET` (in `storage.go`, table `receiver_sets`) before it returns. Only then does `handlePush` write 202 with an empty body and flush it, and only after the flush does it call `actOnSET`. A SET the receiver could not store is answered 503 with no SET error code, because nothing was found wrong with the SET, and the Looking Glass session shows `Receiver: SET validated and not stored`.

`TestReceiverAnswersForASETBeforeItActsOnIt` replaces the federation service, which the receiver calls when it acts on a session-revoked SET, with a server that holds its response open. It pushes a SET and asserts that 202 comes back while that call is still open. At that moment it asserts that the Looking Glass session shows `Receiver: SET validated and stored` and no `Receiver: SET processed`, and that `ReceivedSETsNotActedOn` returns this SET with its session and delivery method. Once the held call is released, it asserts that the receiver recorded its response actions and that the store lists nothing left to act on.

`TestReceiverAnswers503ForASETItCouldNotStore` puts a trigger on `receiver_sets` that refuses every insert, and pushes a valid SET. It asserts 503 with no `err`, that the Looking Glass session shows `Receiver: SET verified`, `Receiver: SET validated and not stored` with the SET's `jti`, and no `Receiver: SET validated and stored`, and that the receiver recorded no response action for the SET. With the trigger dropped it pushes the same SET again, and asserts 202 and that the receiver acted on it.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows the order of storing, answering and acting.
