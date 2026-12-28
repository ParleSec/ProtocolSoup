---
id: push-001
name: SET Recipient validates that it can parse the SET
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
related_concepts:
  - jwt
normative_level: SHALL
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  Upon receipt of a SET, the SET Recipient SHALL validate that all of the
  following are true: The SET Recipient can parse the SET.
summary: A SET Recipient checks that a pushed JWT parses as a SET before it accepts it, and refuses one that does not.
aliases:
  - SET validation
  - invalid_request
  - malformed SET
  - JWT that is not a SET
---
## What this requires

RFC 8935 Section 2 lists what a SET Recipient checks: "Upon receipt of a SET, the SET Recipient SHALL validate that all of the following are true:" The first item is "The SET Recipient can parse the SET." The section also says where parsing is defined: "SET parsing, issuer identification, and audience identification are defined in [RFC8417]."

Parsing is therefore more than decoding a JWT. The body has to be a JWT with what RFC 8417 puts in every SET: a `jti`, an `iat`, and an `events` claim that is a JSON object with at least one member, each named by a URI and each with a JSON object as its value. A body that fails is answered as Section 2.3 says, with status 400, and Section 2.4 registers the error code `invalid_request` for a request body that cannot be parsed as a SET.

## Why it exists

A push endpoint takes whatever is posted to it. The issuer's key may sign other kinds of token too, and a Recipient that checked only the signature would acknowledge any of them. RFC 8417 Section 4.3 names the defence: "Validating that the JWT has an "events" claim will be effective in preventing attackers from passing other kinds of JWTs off as SETs." The acknowledgement matters as well: once a Recipient has acknowledged a SET it "MUST NOT expect or depend on a SET Transmitter to retransmit a SET", so acknowledging a body it cannot read loses the event.

## What non-compliance looks like

A Recipient verifies the signature, answers 202, and hands the token to a worker that finds no `events` claim and discards it. The Transmitter has its acknowledgement and deletes the SET. Another Recipient lets the missing claim raise an exception and answers 500, which a Transmitter reads as a temporary fault and answers by pushing the same unparseable body again.

## How ProtocolSoup tests it

`validateAndStoreSET` in `receiver_service.go` parses the body as a JWT and then applies `setProfileViolation` and `setRequiredClaimViolation` from `receiver.go`, before it looks for a key. A body that is not a JWT, a JWT that lacks `jti`, `iat` or `events`, and one whose `events` claim is not what RFC 8417 requires all get `invalid_request`. `handlePush` answers HTTP 400 with that code in `err`, and the JWT is neither stored nor acted on.

`TestPushedJWTWithoutTheClaimsOfASETIsRefused` signs twelve JWTs with the Transmitter's key, each a session-revoked SET with one fault: a `jti` that is absent, empty, a number or an array; an `events` claim that is absent, empty, an array or a string; a member name that is not a URI; or a payload that is not a JSON object. It pushes each to the built-in receiver, asserts 400 `invalid_request` for each, and asserts that the receiver recorded no response action. Two SETs that RFC 8417 allows, one with an empty payload and one with a URN as its event identifier, are answered 202.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows the refusal.
