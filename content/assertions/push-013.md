---
id: push-013
name: Error response is a JSON object with err and description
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
normative_level: MUST
normative_anchors:
  - rfc: RFC 8935
    sections: ["2.3", "2.4"]
assertion_text: >-
  The "Content-Type" header field of this response MUST be
  "application/json", and the body MUST be a UTF-8 encoded JSON [RFC8259]
  object containing the following name/value pairs: err: A Security Event
  Token Error Code (see Section 2.4). description: A UTF-8 string containing
  a human-readable description of the error that may provide additional
  diagnostic information.
summary: A SET Recipient that refuses a pushed SET answers with application/json and a JSON object that carries an err code and a description.
aliases:
  - set error response
  - err and description
  - security event token error code
  - push error body
---
## What this requires

RFC 8935 Section 2.3 fixes the shape of the 400 response to a refused push. The response is `application/json`, and its body is a JSON object with two members.

`err` is "A Security Event Token Error Code (see Section 2.4)." Section 2.4 defines the codes as "strings that identify a specific category of error that may occur when parsing or validating a SET", and lists the first six: `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`, `authentication_failed` and `access_denied`. The list can grow, and only through the registry: "Every Security Event Token Error Code MUST have a unique name registered in the IANA "Security Event Token Error Codes" registry established by Section 7.1."

`description` is "A UTF-8 string containing a human-readable description of the error that may provide additional diagnostic information." What it says is left to the recipient: "The exact content of this field is implementation specific."

## Why it exists

The two members have two readers. The SET Transmitter is a program, and `err` is what it branches on. Section 4 says the response is defined "in such a way as to provide the SET Transmitter with the information necessary to determine what further action is required, if any, in order to meet their requirements", and gives the case of `invalid_request`, a fault in the request body that sending the same SET again will not cure. The description is for the person who reads the Transmitter's log. A fixed media type and fixed member names let a Transmitter read the refusal of any recipient with one parser.

## What non-compliance looks like

A recipient answers with a plain-text message, or with the HTML error page of the proxy in front of it. Or the body is JSON under other names, such as the `error` and `error_description` of an OAuth 2.0 error response. Or `err` holds a code the recipient made up and never registered. In each case a Transmitter that looks for `err` finds nothing it can act on and treats every refusal alike.

## How ProtocolSoup tests it

Every SET error response of the built-in receiver is written by `writeReceiverSSFError` in `receiver_service.go`. It sets `Content-Type: application/json` and encodes a JSON object with the members `err` and `description`. The codes the receiver uses are `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`, `authentication_failed` and `access_denied`, all from Section 2.4.

`TestRefusedPushStatesTheLanguageOfItsDescription` sends the push endpoint five requests it refuses: a JWT that is not a SET, a body that is not a JWT, and a SET with another bearer token, with a prefix of the token and with no token. It decodes each response body as a JSON object and asserts that `err` is the expected code, `invalid_request` for the first two and `authentication_failed` for the rest, that `description` is not empty, and that the `Content-Type` header is `application/json`.

The captured failing exchange, `push-error-is-a-json-object`, has the Transmitter issue a Verification Event for a poll stream the conformance client created, and sends that SET to the push endpoint with no `Authorization` header. It checks that the media type of the response is `application/json`, that `err` is `authentication_failed` and that `description` is a string that is not empty. There is no passing exchange. The requirement constrains the response to a push the receiver refuses, so every exchange that shows it is a refusal.
