---
id: push-009
name: Retransmission only after a recoverable error
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - transmitter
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
  The SET Transmitter should not retransmit a SET unless the SET Transmitter
  suspects that previous transmissions may have failed due to potentially
  recoverable errors (such as network outage or temporary service interruption
  at either the SET Transmitter or SET Recipient). In all other cases, the SET
  Transmitter SHOULD NOT retransmit a SET.
summary: A SET Transmitter pushes a SET again only when the earlier attempt may have failed for a reason that could pass, and waits before it does.
aliases:
  - push retry
  - retransmission policy
  - recoverable error
  - retry backoff
---
## What this requires

RFC 8935 Section 2: "The SET Transmitter should not retransmit a SET unless the SET Transmitter suspects that previous transmissions may have failed due to potentially recoverable errors (such as network outage or temporary service interruption at either the SET Transmitter or SET Recipient). In all other cases, the SET Transmitter SHOULD NOT retransmit a SET."

A Transmitter therefore sorts each failed push into one of two kinds. A failure that may clear by itself, such as no response or an overloaded Recipient, allows another attempt. Any other outcome ends the delivery. The next sentence governs the pace of the attempts that are allowed: "The SET Transmitter SHOULD delay retransmission for an appropriate amount of time to avoid overwhelming the SET Recipient (see Section 4)."

## Why it exists

Section 4 explains: "SET Transmitters with high reliability requirements may be tempted to always retry failed transmissions. However, it should be noted that for many types of SET delivery errors, a retry is extremely unlikely to be successful." Its example is the error code a Recipient returns for a body it cannot parse, which "indicates a structural error in the content of the request body that is likely to remain when retransmitting the same SET".

## What non-compliance looks like

A Transmitter retries every push that is not answered with a 2xx status. A SET that a Recipient refuses with 400 and `invalid_audience` is pushed again every few seconds, the Recipient verifies the signature and refuses it each time, and the queue behind it grows.

## How ProtocolSoup tests it

`deliverEvent` in `transmitter.go` makes at most three attempts, waiting one second and then two between them. `pushMayBeRetransmitted` allows the next attempt only after a push with no response, a 5xx status, 408 or 429. Any other response ends the delivery: the SET is deleted and the Looking Glass session shows `Transmitter: push delivery failed`. `RetransmitInterruptedPushes`, which runs every hour, pushes a SET still held for an enabled push stream, which is one whose push was cut off.

`TestPushedSETIsAcknowledgedBy202AndRetransmittedOnlyAfterARecoverableError` points a stream at a test Recipient that always answers one status, fires an event and counts the pushes. For 400, 200, 204 and 403 it asserts one push. For 503, 408 and 429, and for a Recipient that closes the connection without a response, it asserts three pushes and a final failure event that reports the retries as exhausted. In every case it asserts that no success event was emitted, that the failure event quotes the matching RFC 8935 section, and that the Transmitter no longer holds the SET. `TestInterruptedPushIsRetransmittedAndSettled` leaves a SET held on a stream it then writes as enabled, the state a cut-off push leaves behind. It calls `RetransmitInterruptedPushes` and asserts that the Looking Glass session shows `Transmitter: push delivery succeeded` once for the SET and that the Transmitter holds none.

There is no captured exchange. The exchange is a push from the Transmitter to a Receiver's `endpoint_url`, and a capture run reaches only ProtocolSoup's own apps and serves no endpoint for the Transmitter to push to. The first test above runs a Receiver endpoint of its own.
