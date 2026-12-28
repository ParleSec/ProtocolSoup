---
id: push-002
name: SET Recipient validates that it is an intended audience
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - receiver
patterns:
  - push-based
  - audience-restricted
problem_domains:
  - security-events
  - authorization
related_concepts:
  - jwt
normative_level: SHALL
normative_anchors:
  - rfc: RFC 8935
    sections: ["2"]
assertion_text: >-
  Upon receipt of a SET, the SET Recipient SHALL validate that all of the
  following are true: [...] The SET Recipient is identified as an intended
  audience of the SET.
summary: A SET Recipient accepts a pushed SET only when the SET's aud claim identifies it, and refuses a SET addressed to anyone else.
aliases:
  - aud validation
  - invalid_audience
  - intended audience
  - SET audience check
---
## What this requires

RFC 8935 Section 2 has a SET Recipient validate, for every SET it receives, that "The SET Recipient is identified as an intended audience of the SET." It adds that "SET parsing, issuer identification, and audience identification are defined in [RFC8417]", which puts the audience in the `aud` claim. RFC 7519 Section 4.1.3 is the rule behind it: "If the principal processing the claim does not identify itself with a value in the "aud" claim when this claim is present, then the JWT MUST be rejected."

The Recipient therefore has an identifier of its own, looks for it among the values of `aud`, and refuses the SET when it is not there. RFC 8935 Section 2.4 registers the error code `invalid_audience` for that refusal, and Section 2.3 has it sent with status 400.

## Why it exists

A valid signature shows who issued a SET. It does not show who the SET was meant for, because a Transmitter typically signs the SETs of all its Receivers with one key. The audience check is what stops a SET issued for one Receiver from being replayed to another. OpenID SSF 1.0 Section 4.1.8 warns about the same boundary from the Transmitter's side: an `aud` that names Receivers which are not one entity "would lead to unintended data disclosure".

## What non-compliance looks like

A Receiver accepts every SET that its Transmitter signed. A session-revoked SET issued on one tenant's stream reaches another tenant's push endpoint, where it is acknowledged with 202 and acted on. A weaker form of the fault is a loose comparison: matching `aud` by prefix, or without regard to case, accepts identifiers the Receiver was never given.

## How ProtocolSoup tests it

The identifier of the built-in receiver is its Transmitter's Issuer followed by `/receiver` (`builtInReceiverAudience` in `receiver.go`). After it has verified the signature and the issuer, `validateAndStoreSET` in `receiver_service.go` reads `aud` as a string or an array of strings and requires one value to equal the identifier exactly. A SET that fails gets `invalid_audience`, and `handlePush` answers HTTP 400.

`TestPushedSETForAnotherAudienceIsRefused` signs SETs with the Transmitter's key and Issuer and pushes them to the built-in receiver. With an `aud` on another host, the Issuer without `/receiver`, the identifier with a trailing slash, the identifier in upper case, and two unrelated audiences, each is answered 400 `invalid_audience`. With the identifier alone, and with the identifier beside another audience, each is answered 202.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows the refusal.
