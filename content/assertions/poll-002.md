---
id: poll-002
name: returnImmediately answered without waiting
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
normative_level: SHOULD
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.2"]
assertion_text: >-
  returnImmediately An OPTIONAL JSON boolean value that indicates the SET
  Transmitter SHOULD return an immediate response even if no results are
  available (short polling).
summary: A SET Transmitter answers a poll that carries returnImmediately true at once, with an empty sets object when it has no SET to return.
aliases:
  - returnImmediately
  - short polling
  - short poll
  - immediate poll response
---
## What this requires

RFC 8936 Section 2.2 defines the request parameter: "returnImmediately An OPTIONAL JSON boolean value that indicates the SET Transmitter SHOULD return an immediate response even if no results are available (short polling)." The sentence after it gives the other case: "The default value is "false", which indicates the request is to be treated as an HTTP long poll, per Section 2 of [RFC6202]."

The SET Recipient chooses per request. With the value true, the SET Transmitter answers with whatever it holds for the Recipient at that moment, and when it holds nothing the answer is a response with no SETs in it.

## Why it exists

Section 2.1 allows both styles of polling: "Requests MAY be made at a periodic interval (short polling) or requests MAY wait, pending availability of new SETs using long polling, per Section 2 of [RFC6202]." Which one suits depends on the Recipient: a scheduled job or a step a person runs in a user interface cannot sit on an open connection until a timeout. The parameter puts that choice on the wire. It also completes the acknowledge-only request of Section 2.4.2, which says "If the poll needs to return immediately, then "returnImmediately" MUST also be present with the value "true"."

## What non-compliance looks like

A SET Transmitter ignores the parameter and holds every poll that finds no SET until its timeout. A Recipient that asked for a short poll waits, and if its HTTP client gives up first it records a failed request although its acknowledgements were taken in. The reverse fault is a Transmitter that looks only for the member's presence and treats a request that carries the value false as a short poll too.

## How ProtocolSoup tests it

`handlePoll` in `handlers.go` decodes `returnImmediately` into a pointer and treats the request as a short poll only when the member is present and true. In that case it skips `AwaitTransmittableSET` and goes straight to reading the SETs held for the stream, so the answer is 200 with the SETs, or with an empty `sets` object. Any other request is a long poll, held for up to `PollTimeout`, 10 seconds. The stream lab's own Receiver polls this way: `pollRequest` in `frontend/src/lookingglass/ssf/receiver.ts` sends `maxEvents` 10 and `returnImmediately` true.

`TestLongPollIsAnsweredOnceASETIsAvailable` sets the timeout interval of a long poll to an hour, so a request the Transmitter held would not be answered while the test runs. Its case `returnImmediately true with no SET` polls a stream that holds no SET through an HTTP client that gives up after five seconds, and asserts that the request is answered 200 with no SET.

The captured passing exchange, `return-immediately`, has the conformance client act as an Event Receiver. It polls a stream it created, for which the Transmitter holds no SET, with `returnImmediately` true. The response is checked to be 200 with an empty `sets` object. There is no failing exchange: the requirement says what the Transmitter does with a request it accepts, and no request a Receiver sends is refused under it.
