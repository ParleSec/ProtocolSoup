---
id: poll-004
name: Acknowledgement before local action on a polled SET
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - receiver
patterns:
  - polling
problem_domains:
  - security-events
related_concepts:
  - jwt
  - caep
  - risc
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.4"]
assertion_text: >-
  SET Recipients SHOULD acknowledge receipt before taking any local actions
  based on the SETs to avoid unnecessary delay in acknowledgement, where
  possible.
summary: A SET Recipient acknowledges a polled SET once it has validated it, and only then acts on what the SET says.
aliases:
  - ack
  - acknowledge before acting
  - poll acknowledgement
  - setErrs
---
## What this requires

RFC 8936 Section 2.4 sets the order of a SET Recipient's work on the SETs a poll returned. The Recipient "parses and validates that received SETs meet its own requirements and SHOULD acknowledge receipt in a timely fashion (e.g., seconds or minutes) so that the SET Transmitter can mark the SETs as received." The requirement follows: "SET Recipients SHOULD acknowledge receipt before taking any local actions based on the SETs to avoid unnecessary delay in acknowledgement, where possible."

So the sequence is validate, acknowledge, act. The acknowledgement is the `ack` member of the next poll request. Section 2.1 says what comes before it: "Before acknowledgement, SET Recipients validate the received SETs and retain them in a manner appropriate to the recipient's requirements."

## Why it exists

The sentence gives its reason: "to avoid unnecessary delay in acknowledgement". Until a SET is acknowledged the SET Transmitter keeps it and returns it again, since Section 2.3 has a poll response carry "SETs that are being retransmitted after not having been acknowledged". Local actions can be slow and can fail, and an acknowledgement that waits for them ties the Transmitter's buffer to systems it knows nothing about.

The acknowledgement is not a report on those actions either. Section 2 says "The SET Recipient SHALL NOT use the event acknowledgement mechanism to report event errors other than those relating to the parsing and validation of the SET."

## What non-compliance looks like

A SET Recipient acknowledges a SET only after its downstream work has succeeded. While that work runs, each poll returns the same SETs, and a Recipient that does not deduplicate by `jti` acts on them twice. When the work fails the SET is never acknowledged.

## How ProtocolSoup tests it

Two parts of ProtocolSoup share the Recipient's role for a Looking Glass session's poll stream. The stream lab in the browser polls: `pollAndAck` in `frontend/src/lookingglass/flows/ssf-lab.ts` validates each SET of a poll response and then sends an acknowledge-only request, with `ack` for the SETs that passed and `setErrs` for those that failed. The state of the session's relying party is kept on the server by the built-in receiver. `handlePoll` in `handlers.go` hands the SETs that the request acknowledged to `ActOnAcknowledgedSETs` in `receiver_service.go`, which validates, stores and acts on each. A polled SET is acted on once the poll request has named it in `ack`, and one named in `setErrs` is never acted on.

`TestPolledSETIsActedOnOnceItIsAcknowledged` gives a session a poll stream that holds a RISC account-disabled SET. It polls without acknowledging and asserts that the account is still enabled, that no response action exists for the session, and that the built-in receiver was not given the SET. Reporting that SET in `setErrs` is asserted to change none of this. It fires a second event, polls, and asserts the account is still enabled, then sends `ack` with the second SET's `jti` and asserts that the account is now disabled and a response action is recorded for that SET.

There is no captured exchange. The requirement binds the SET Recipient, and in a capture the conformance client is the Recipient that polls, so a recording would show the client's own conduct and not ProtocolSoup's.
