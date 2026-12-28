---
id: push-012
name: 400 Bad Request for a SET that fails validation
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
    sections: ["2.3"]
assertion_text: >-
  When the SET Recipient detects an error parsing, validating, or
  authenticating a SET transmitted in a SET Transmission Request, the SET
  Recipient SHALL respond with an HTTP Response Status Code of 400 (Bad
  Request).
summary: A SET Recipient answers a pushed SET it cannot parse, validate or authenticate with 400, whichever of the three failed.
aliases:
  - push delivery error status
  - set transmission request 400
  - authentication_failed status
---
## What this requires

RFC 8935 Section 2.3 gives one status code for every fault a SET Recipient finds in a pushed SET: "When the SET Recipient detects an error parsing, validating, or authenticating a SET transmitted in a SET Transmission Request, the SET Recipient SHALL respond with an HTTP Response Status Code of 400 (Bad Request)."

The three verbs cover the checks Section 2 lists. A body that is not a SET fails parsing. A SET that does not name the recipient as an audience, or whose issuer the recipient does not take SETs from, fails validation. A request whose sender the recipient cannot authenticate fails authentication, and it is answered 400 as well, not 401: the error code `authentication_failed` in the body says which kind of fault it was. The example Section 2.3 gives for an expired access token is a 400 response.

Other status codes remain for faults that are not about the SET: "In the event of a general HTTP error condition, the SET Recipient responds with the applicable HTTP Status Code, as defined in Section 6 of [RFC7231]."

## Why it exists

The status tells the SET Transmitter whether sending the same SET again can help. Section 2 says "The SET Transmitter should not retransmit a SET unless the SET Transmitter suspects that previous transmissions may have failed due to potentially recoverable errors (such as network outage or temporary service interruption at either the SET Transmitter or SET Recipient)." A 400 says the recipient received the request and refused it. A 5xx, or no response, says delivery may not have happened. Section 4 adds that for many delivery errors "a retry is extremely unlikely to be successful". One status for every refusal keeps the two cases apart, and the error code in the body carries the detail.

## What non-compliance looks like

A recipient answers a push that carries no valid credential with 401 and a `WWW-Authenticate` challenge, as a protected resource would. Or it answers a malformed SET with 422, or with 200 and an error in the body. A SET Transmitter that takes 202 as delivery and 400 as refusal then has to guess what the other status means, and may send again a SET that will be refused every time.

## How ProtocolSoup tests it

`handlePush` in `receiver_service.go` serves the push endpoint of the built-in receiver, `/ssf/receiver/push`. It compares the `Authorization` header with the deployment's bearer token in constant time and answers a mismatch with 400 and `authentication_failed`. A request whose `Content-Type` is not `application/secevent+jwt`, an empty body, and a SET the receiver refuses are answered 400 with the error code of the fault. When the receiver could not obtain what it validates a SET against, or could not store the SET, it has found no fault in the SET: it answers 503 and names no error code, the general HTTP error condition of Section 2.3.

`TestPushedJWTWithoutTheClaimsOfASETIsRefused` pushes twelve signed JWTs whose `jti` or `events` claim is missing or malformed and asserts 400 with `invalid_request` for each, and that the receiver recorded no response action for them. `TestPushedSETForAnotherAudienceIsRefused` pushes SETs whose `aud` does not hold the receiver's identifier and asserts 400 with `invalid_audience`; a SET whose `aud` holds the identifier, alone or among others, is answered 202. `TestRefusedPushStatesTheLanguageOfItsDescription` sends five pushes: a JWT that is not a SET, a body that is not a JWT, and a SET with another bearer token, with a prefix of the token and with no token. It asserts 400 for each, with `invalid_request` for the first two and `authentication_failed` for the other three.

The captured failing exchange, `unauthenticated-push-answered-400`, has the Transmitter issue a Verification Event for a poll stream the conformance client created, and sends that SET to the push endpoint with no `Authorization` header. The SET is one the Transmitter issued, so the missing credential is the request's one fault. The receiver answers 400 with `authentication_failed`. There is no passing exchange. The requirement constrains the response to a push the receiver refuses, so every exchange that shows it is a refusal.
