---
id: poll-006
name: Long poll held until a SET is available or the timeout elapses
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.5"]
assertion_text: >-
  If no SETs are available at the time of the request, the SET Transmitter
  SHALL delay responding until a SET is available or the timeout interval has
  elapsed unless the poll request parameter "returnImmediately" is present
  with the value "true".
summary: A SET Transmitter with no SET to return holds a poll request open until one is available or its timeout passes, unless the request carries returnImmediately true.
aliases:
  - long polling
  - long poll
  - returnImmediately
  - poll timeout
---
## What this requires

RFC 8936 Section 2.5 says when a poll is answered: "If no SETs are available at the time of the request, the SET Transmitter SHALL delay responding until a SET is available or the timeout interval has elapsed unless the poll request parameter "returnImmediately" is present with the value "true"."

Section 2.2 makes the long poll the default and leaves the interval to the two parties: "The default value is "false", which indicates the request is to be treated as an HTTP long poll, per Section 2 of [RFC6202]. The timeout for the request is part of the configuration between the participants, which is out of scope of this specification." A request with no `returnImmediately` member, or with the value false, is therefore held. Section 2.4.2 applies the same rule to a request that only acknowledges: "If it is "false", then a long poll will still occur until an event is ready to be returned, even though no events will be returned."

## Why it exists

A long poll gives a SET Recipient delivery close to the moment of the event without an endpoint of its own. Section 2.1 states the expectation: "long polling will typically result in retrieving one or more SETs unless a timeout occurs". A Recipient written to that expectation sends its next request as soon as the last one is answered, so a Transmitter that answered an empty poll at once would be polled in a tight loop.

## What non-compliance looks like

A SET Transmitter answers every poll at once whatever the request says, and a Recipient that relies on the default floods it with empty polls. Or the Transmitter holds a request with no upper limit: an intermediary cuts the idle connection, and the Recipient sees a transport error where it should see an empty `sets` object.

## How ProtocolSoup tests it

`handlePoll` in `handlers.go` records the request's acknowledgements and then, unless `returnImmediately` is true, calls `AwaitTransmittableSET` in `transmitter.go` with `PollTimeout`, 10 seconds. That function takes the channel from `Storage.Changed`, returns if the stream is enabled and holds a SET, and otherwise waits for the channel, the timeout, or the end of the request. `storage.go` closes the channel when a SET is stored or a stream is updated or deleted. A paused or disabled stream has no SET available, and the wait does not depend on `maxEvents`.

`TestPollWithoutReturnImmediatelyTrueWaitsForTheTimeoutInterval` sets the timeout to 300 milliseconds and polls a stream with no SET: with no `returnImmediately` member, with the value false, and with `maxEvents` 0. Each time, and for a paused stream that holds a SET, it asserts that no SET is returned, that the answer took at least the timeout, and that the Looking Glass event reports a timeout.

`TestLongPollIsAnsweredOnceASETIsAvailable` sets the timeout to an hour. It asserts that a long poll returns the one SET made while it waited, that a waiting poll with `maxEvents` 0 ends when a SET is made and returns none, and that a waiting poll returns a paused stream's held SET once the stream is enabled.

The captured passing exchange, `long-poll-until-a-set-is-available`, has the conformance client act as an Event Receiver. It polls a stream that holds no SET, in a request with no `returnImmediately` member. With that request still open it sends a verification request, and the poll is then answered with the Verification Event that carries the request's state. The scenario fails if the poll is answered first. There is no failing exchange: the requirement says what the Transmitter does, and no request a Receiver sends is refused under it.
