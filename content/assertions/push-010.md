---
id: push-010
name: Push request body is the SET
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
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: RFC 8935
    sections: ["2.1"]
assertion_text: >-
  The request body MUST consist of the SET itself, represented as a JSON Web
  Token (JWT) [RFC7519].
summary: A SET Transmitter sends a push request whose body is the SET as a JWT and nothing else.
aliases:
  - push request body
  - application/secevent+jwt
  - SET Transmission Request
  - compact JWT body
---
## What this requires

RFC 8935 Section 2.1: "The request body MUST consist of the SET itself, represented as a JSON Web Token (JWT) [RFC7519]." The body is one SET in its JWT form. It is not a JSON document that carries the SET in a member, not a form field, and not a list of several SETs.

The sentence sits with the rest of the request's definition. The request is a POST: "To transmit a SET to a SET Recipient, the SET Transmitter makes an HTTP POST request to a TLS-enabled HTTP endpoint provided by the SET Recipient." Its headers are fixed as well: "The "Content-Type" header field of this request MUST be "application/secevent+jwt" as defined in Sections 2.3 and 7.2 of [RFC8417], and the "Accept" header field MUST be "application/json"."

## Why it exists

With the SET as the whole body, the Recipient validates exactly the bytes the issuer signed, and there is no envelope whose parsing could go wrong first. One SET to a request also makes the response unambiguous. Section 2 describes it as "either acknowledging successful transmission of the SET or indicating that an error occurred while receiving, parsing, and/or validating the SET", which has one meaning only when the request carried one SET. Poll delivery, which returns several SETs at once, has to wrap them in a JSON object and acknowledge them one by one.

## What non-compliance looks like

A Transmitter posts `application/json` with the SET inside an object, or with the decoded claims of the SET and no signature, or batches the SETs of the last minute into an array. A Recipient that follows the RFC cannot parse any of these as a SET and answers 400 with `invalid_request`. A Recipient that accepts the decoded claims has given up the signature check.

## How ProtocolSoup tests it

`attemptDelivery` in `transmitter.go` builds the push as a POST to the stream's `endpoint_url` whose body is the stored compact serialisation of the SET and nothing else, with `Content-Type: application/secevent+jwt` and `Accept: application/json`. If the Receiver supplied an `authorization_header` for the stream, the request carries it.

`TestPushDeliveryToReceiverEndpointURL` starts a listener, creates a push stream whose `endpoint_url` is the listener, and asks the Transmitter to verify the stream with the state `probe`. It asserts that the listener received the content type `application/secevent+jwt` and the authorization value the stream was created with. It asserts that the request body is one JWS in the compact serialisation and nothing else, three base64url parts joined by two dots, and that its signature verifies with the Transmitter's key. It then decodes the body with `DecodeWithoutValidation` and asserts that it is the SET of the Verification Event: its `sub_id` names the stream, and its one event is of the verification type with the state `probe`.

There is no captured exchange. The exchange is a push from the Transmitter to a Receiver's `endpoint_url`, and a capture run reaches only ProtocolSoup's own apps and serves no endpoint for the Transmitter to push to. The test above runs a Receiver endpoint of its own.
