---
id: push-006
name: Further steps run asynchronously from delivery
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
  Any additional steps SHOULD be executed asynchronously from delivery to
  minimize the time the SET Transmitter is waiting for a response.
summary: A SET Recipient acts on a pushed SET apart from the delivery exchange, so the Transmitter's wait does not depend on what the SET sets in motion.
aliases:
  - asynchronous SET processing
  - process after acknowledgement
  - deferred event handling
---
## What this requires

RFC 8935 Section 2: "Any additional steps SHOULD be executed asynchronously from delivery to minimize the time the SET Transmitter is waiting for a response." The additional steps are whatever the Recipient does beyond the validation and persistence that come before its response. Asynchronously from delivery means the push exchange does not wait for those steps, and their outcome is not reported in it.

This is the third of three sentences that shape a push handler. The Recipient answers "Once the SET has been validated and persisted", does no further processing "prior to sending this response", and runs the rest on its own time.

## Why it exists

The sentence states its purpose: the Transmitter should wait as little as possible. A Transmitter delivers to many Recipients and decides from each response whether to push again, so a slow response costs it capacity and can look like a failure. Running the work apart from delivery has a consequence the RFC also states: the Recipient "MUST NOT expect or depend on a SET Transmitter to retransmit a SET" once it has acknowledged it, so work that is deferred has to survive on the Recipient's side until it is done.

## What non-compliance looks like

A Recipient does everything inside the request and answers when it has finished, so the Transmitter's wait is the sum of the Recipient's downstream calls. A Recipient that does defer the work, but only to an in-memory queue, follows the sentence and defeats its purpose: it answers 202, restarts, and never acts on a SET the Transmitter has already let go of.

## How ProtocolSoup tests it

`handlePush` in `receiver_service.go` flushes the 202 and then calls `actOnSET`, which runs the response actions and records in the store, with `MarkReceivedSETActedOn`, that the SET was acted on. Because the SET was stored before the response, the work can be picked up again: when the plugin starts it calls `ActOnStoredSETs`, which reads the SETs stored and not yet acted on and acts on each.

`TestReceiverAnswersForASETBeforeItActsOnIt` holds open the federation service request that acting on a session-revoked SET makes, pushes the SET, and asserts that 202 arrives while the action is still running. After the request is released, it asserts that the response actions were recorded and that nothing is left to act on. `TestReceiverActsOnTheSETsItStoredAndHadNotActedOn` stores a SET as a receiver that stopped after answering would have left it, creates a new `ReceiverService` on the same store and calls `ActOnStoredSETs`. It asserts that the receiver recorded response actions, that the store lists nothing pending, that a second call takes no further action, and that handing the same SET to `acceptSET` again returns success with nothing to act on.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the tests above show when the receiver acts.
