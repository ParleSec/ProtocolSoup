---
id: push-014
name: Content-Language on a push error response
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 8935
    sections: ["2.3"]
assertion_text: >-
  The response MUST include a "Content-Language" header field whose value
  indicates the language of the error descriptions included in the response
  body.
summary: A SET Recipient that refuses a pushed SET says in a Content-Language header which language its error description is written in.
aliases:
  - content-language header
  - error description language
  - accept-language push delivery
---
## What this requires

The `description` member of a push error response is text for a person, and RFC 8935 Section 2.3 has the response say what language it is in: "The response MUST include a "Content-Language" header field whose value indicates the language of the error descriptions included in the response body."

The same section says how a recipient with more than one language picks: "If the SET Recipient can provide error descriptions in multiple languages, they SHOULD choose the language to use according to the value of the "Accept-Language" header field sent by the SET Transmitter in the transmission request, as described in Section 5.3.5 of [RFC7231]." It also gives the fallback: "If the SET Transmitter did not send an "Accept-Language" header field, or if the SET Recipient does not support any of the languages included in the header field, the SET Recipient MUST respond with messages that are understandable by an English-speaking person, as described in Section 4.5 of [RFC2277]."

The header is required on every error response, including that of a recipient that has one language only.

## Why it exists

The error code is for the SET Transmitter's program and the description is for the people who run it. A description reaches them through a log or a console that may show it beside messages from many recipients. The header lets that tooling label the text, or pick the reader it goes to, without guessing the language from the words.

## What non-compliance looks like

A recipient writes its descriptions in English and sends no `Content-Language` header, on the view that the language is obvious. Or the header is set where the application writes the error and is missing on the refusal a proxy or an authentication layer writes before the application runs, so the response to an unauthenticated push lacks it. Or the header names one language and the description is written in another.

## How ProtocolSoup tests it

Every SET error response of the built-in receiver is written by `writeReceiverSSFError` in `receiver_service.go`, which sets `Content-Language: en`. The receiver has its descriptions in English only, the language Section 2.3 has a recipient fall back to, and does not read `Accept-Language`. The refusal of a push without the deployment's bearer token goes through the same function, so it carries the header too.

`TestRefusedPushStatesTheLanguageOfItsDescription` sends the push endpoint five requests it refuses: a JWT that is not a SET, a body that is not a JWT, and a SET with another bearer token, with a prefix of the token and with no token. It asserts that each response carries `Content-Language: en` beside a body with an error code and a description.

The captured failing exchange, `push-error-states-its-language`, has the Transmitter issue a Verification Event for a poll stream the conformance client created, and sends that SET to the push endpoint with no `Authorization` header. It checks that the 400 response carries a `Content-Language` header. There is no passing exchange. The requirement constrains the response to a push the receiver refuses, so every exchange that shows it is a refusal.
