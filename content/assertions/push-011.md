---
id: push-011
name: 202 Accepted acknowledges a valid SET
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - transmitter
  - receiver
patterns:
  - push-based
  - back-channel
problem_domains:
  - security-events
normative_level: SHALL
normative_anchors:
  - rfc: RFC 8935
    sections: ["2.2"]
assertion_text: >-
  If the SET is determined to be valid, the SET Recipient SHALL acknowledge
  successful transmission by responding with HTTP Response Status Code 202
  (Accepted) (see Section 6.3.3 of [RFC7231]).
summary: A SET Recipient acknowledges a valid pushed SET with status 202 and an empty body, and a Transmitter takes no other status as the acknowledgement.
aliases:
  - 202 Accepted
  - push acknowledgement
  - success response
  - 200 OK for a pushed SET
---
## What this requires

RFC 8935 Section 2.2: "If the SET is determined to be valid, the SET Recipient SHALL acknowledge successful transmission by responding with HTTP Response Status Code 202 (Accepted) (see Section 6.3.3 of [RFC7231])." The next sentence completes the response: "The body of the response MUST be empty."

The status is not a choice among success codes. A Recipient that returns 200 or 204 for a valid SET has not sent the acknowledgement the RFC defines, and a Transmitter that reads the RFC strictly has not received one.

## Why it exists

The status 202 says a request was accepted and that the work it asks for is not finished (RFC 9110 Section 15.3.3). That is the Recipient's position under RFC 8935 Section 2, which has it answer "Once the SET has been validated and persisted" and before it acts. A single fixed status also gives the Transmitter one signal for the moment that matters to it: after the acknowledgement the Recipient "MUST NOT expect or depend on a SET Transmitter to retransmit a SET", so the Transmitter needs to know exactly when it may stop holding one.

## What non-compliance looks like

A Recipient answers 200 with a small JSON status document, as its other webhooks do. A lenient Transmitter treats any 2xx status as success and hides the fault. That leniency has a cost: a 200 from something that is not the Recipient, such as a proxy's default page, is taken as delivery and the SET is deleted. A strict Transmitter reports the same Recipient as failing every delivery.

## How ProtocolSoup tests it

`handlePush` in `receiver_service.go` answers a SET that passed validation and was stored with status 202, `Content-Length: 0` and no body. On the sending side, `pushAcknowledged` in `transmitter.go` is true for 202 only. Any other status, another 2xx included, is a failed delivery, and a 200 or a 204 is not pushed again.

`TestPushDeliveryAcceptedNotOK` triggers a session-revoked event in a session, reads the HTTP exchanges the Looking Glass session recorded for push delivery, and asserts that one has the response status 202 and none has 200. `TestPushedSETIsAcknowledgedBy202AndRetransmittedOnlyAfterARecoverableError` points a stream at a test Recipient that answers 200, and in another case 204. It asserts that the SET was pushed once, that no `Transmitter: push delivery succeeded` event was emitted, and that the `Transmitter: push delivery failed` event is annotated with RFC 8935 Section 2.2 and the text `202 (Accepted)`.

There is no captured exchange. A push to the built-in receiver needs the deployment's bearer token, which a capture run does not hold, and a capture run serves no endpoint for the Transmitter to push to. The two tests above cover both directions.
