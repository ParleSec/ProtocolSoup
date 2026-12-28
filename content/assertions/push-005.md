---
id: push-005
name: No processing beyond validation before the response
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
normative_level: SHOULD NOT
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  The SET Recipient SHOULD NOT perform further processing of the SET beyond
  the required validation steps prior to sending this response.
summary: A SET Recipient does nothing with a pushed SET beyond validating and storing it until it has sent its response.
aliases:
  - processing before acknowledgement
  - synchronous SET processing
  - push response latency
---
## What this requires

RFC 8935 Section 2: "The SET Recipient SHOULD NOT perform further processing of the SET beyond the required validation steps prior to sending this response." The response meant is the one of the sentence before, "a response indicating that the SET was successfully delivered". The required validation steps are the five checks the section lists: that the SET parses, is authentic, names the Recipient as an audience, comes from a recognised issuer, and is one the Recipient will accept from this Transmitter. The sentence before also places storing the SET ahead of the response.

Everything the SET is for comes after the response: ending sessions, disabling an account, calling other services, notifying anyone.

## Why it exists

The next sentence of the RFC gives the reason: additional steps run apart from delivery "to minimize the time the SET Transmitter is waiting for a response". There is a second effect. The response reports delivery, and Section 2.2 ties the 202 to the SET being "determined to be valid", not to anything having been done about it. If acting on the SET comes first, a fault in a downstream system turns into a slow or failed response, and the Transmitter reads a delivery problem where there was none.

## What non-compliance looks like

A push handler verifies the SET, revokes the user's sessions, calls two internal services and then answers 202. On a slow day the Transmitter's HTTP client times out first. The Transmitter treats no response as a recoverable error and pushes the SET again while the first request is still working, so the Recipient does the work twice. If a downstream call fails and the handler answers 500, the Transmitter retries a SET that was delivered correctly the first time.

## How ProtocolSoup tests it

In `handlePush` in `receiver_service.go`, the only work between the last validation step and the 202 is storing the SET. The response is written and flushed, and then `actOnSET` runs the response actions, which for a session-revoked SET include a request to the federation service. It runs with a context that the end of the push request does not cancel.

`TestReceiverAnswersForASETBeforeItActsOnIt` makes the slow downstream case happen on purpose: a stand-in federation service holds its response open. The test pushes a session-revoked SET and asserts that 202 arrives anyway. While the downstream call is still held, it asserts that the Looking Glass session has no `Receiver: SET processed` event and that the store lists the SET as not acted on. It pushes the same SET again during that time and asserts another 202. After releasing the call, it asserts that the receiver recorded response actions for the SET and emitted `Receiver: SET processed` exactly once.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows that the receiver has not acted on the SET when it answers.
