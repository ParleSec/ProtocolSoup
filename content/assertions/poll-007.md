---
id: poll-007
name: No more SETs than maxEvents, and no limit when it is omitted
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
normative_level: SHOULD NOT
normative_anchors:
  - rfc: RFC 8936
    sections: ["2.2"]
assertion_text: >-
  maxEvents An OPTIONAL integer value indicating the maximum number of
  unacknowledged SETs to be returned. The SET Transmitter SHOULD NOT send
  more SETs than the specified maximum. [...] If this parameter is
  omitted, no limit is placed on the number of SETs to be returned.
summary: A SET Transmitter returns no more SETs than the maxEvents of a poll request, and every SET it holds for the stream when the request states none.
aliases:
  - maxEvents
  - maximum number of SETs
  - maxEvents omitted
  - moreAvailable
---
## What this requires

RFC 8936 Section 2.2 defines the request parameter: "maxEvents An OPTIONAL integer value indicating the maximum number of unacknowledged SETs to be returned. The SET Transmitter SHOULD NOT send more SETs than the specified maximum." The definition ends with the request that states none: "If this parameter is omitted, no limit is placed on the number of SETs to be returned."

The number is the SET Recipient's. A SET Transmitter that holds more SETs than the maximum returns that many and says so in the response, where Section 2.3 defines `moreAvailable` as "A JSON boolean value that indicates if more unacknowledged SETs are available to be returned." Which SETs come first is the Transmitter's choice: "the oldest SETs available MAY be returned first, or another selection algorithm MAY be used". A request with no `maxEvents` asks for every SET held for the Recipient, and the Transmitter applies no maximum of its own.

## Why it exists

The specification gives no rationale, so this is read from the definition. A Recipient validates and stores each SET of a response before it acknowledges it, and the maximum lets it ask for no more than it handles in one pass. The omitted case is fixed for the same reason a default would be: both sides have to agree on what a request without the member means, and the specification settles it as no limit.

## What non-compliance looks like

A SET Transmitter ignores `maxEvents` and returns its whole backlog to a Recipient that asked for five. The Recipient gives up on a response larger than it planned for, acknowledges nothing, and is sent the same response at its next poll.

Or the Transmitter applies a maximum of its own, ten for example, to a request that states none. A Recipient that polls on a schedule and relies on the omitted case falls behind by whatever the stream holds above ten at each poll.

## How ProtocolSoup tests it

`handlePoll` in `handlers.go` decodes `maxEvents` into a pointer. A request with no `maxEvents` member is given `noSETLimit`, and so is one with a value below 0, which states no maximum. `GetPendingEventsForPoll` in `transmitter.go` reads the SETs held for the stream oldest first. For a maximum above 0 it reads one SET more than the maximum, returns the maximum, and sets `moreAvailable` to true when the extra SET was there. For `noSETLimit` it reads every SET held and `moreAvailable` is false. For a maximum of 0 it returns no SET, and `moreAvailable` is true when the stream holds one. The stream lab's own Receiver states a maximum: `pollRequest` in `frontend/src/lookingglass/ssf/receiver.ts` sends `maxEvents` 10.

`TestPollReturnsNoMoreSETsThanMaxEventsAndEverySETHeldWithoutIt` has the Transmitter hold twelve Verification Events for a poll stream and polls it six times with `returnImmediately` true, acknowledging nothing. A request with no `maxEvents` is asserted to return twelve SETs with `moreAvailable` false. One with `maxEvents` 5 returns five with `moreAvailable` true. Requests with `maxEvents` 12, 13 and -1 each return twelve with `moreAvailable` false. One with `maxEvents` 0 returns none with `moreAvailable` true. The test then pauses the stream and asserts that an acknowledge-only poll has `moreAvailable` false, enables it again, acknowledges all twelve SETs in an acknowledge-only poll, and asserts `moreAvailable` false.

There is no captured exchange. A maximum shows only on a stream that holds more SETs than it. A capture asks for Verification Events only, and the Transmitter takes one verification request for a stream in each `min_verification_interval`, so a stream of a capture holds one SET. The test above holds twelve.
