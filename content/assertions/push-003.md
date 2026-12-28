---
id: push-003
name: SET Recipient validates that it accepts SETs from the issuer
protocols:
  - ssf
use_cases:
  - continuous-evaluation
actors:
  - receiver
patterns:
  - push-based
  - signed-assertion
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
  following are true: [...] The SET Issuer is recognized as an issuer that the
  SET Recipient is willing to receive SETs from (e.g., the issuer is listed as
  allowed by the SET Recipient).
summary: A SET Recipient accepts a pushed SET only from an issuer it has chosen to receive SETs from, and refuses a SET that names any other.
aliases:
  - iss validation
  - invalid_issuer
  - issuer allow list
  - trusted SET issuer
---
## What this requires

RFC 8935 Section 2 has a SET Recipient validate that "The SET Issuer is recognized as an issuer that the SET Recipient is willing to receive SETs from (e.g., the issuer is listed as allowed by the SET Recipient)." This is a different check from the one two places before it in the list, "The SET is authentic (i.e., it was issued by the issuer specified within the SET, and if signed, was signed by a key belonging to the issuer)." Authenticity shows who issued the SET. This check asks whether the Recipient wants SETs from that party at all.

The Recipient therefore holds a list of issuers, compares the `iss` of the SET with it, and refuses a SET from anyone else. Section 2.4 registers the error code `invalid_issuer` for the refusal. OpenID SSF 1.0 Section 4.1.6 says what the list is for an SSF Receiver: "Receivers MUST validate that this claim matches the "iss" in the Stream Configuration data, as well as the Issuer from which the Receiver requested the Transmitter Configuration data."

## Why it exists

A SET leads to action: sessions end, accounts are disabled. RFC 8935 Section 3 ties the right to cause that to identity: "Authorization for the eligibility to provide actionable SETs can be determined by using the identity of the SET Issuer, the identity of the SET Transmitter, perhaps using mutual TLS, or via other employed authentication methods." Anyone can run an issuer and sign well-formed SETs with keys of their own, so a signature that verifies is not a reason to act.

## What non-compliance looks like

A Receiver reads `iss` from the incoming SET, fetches that issuer's keys, verifies the signature and accepts. An attacker publishes a JWK Set on a host of their own and signs a session-revoked SET about any user, and the Receiver ends that user's sessions. A milder fault is comparing issuers after normalising them, so that a value with a trailing slash or in another case is taken for the configured Issuer.

## How ProtocolSoup tests it

The built-in receiver is configured with one Issuer, its Transmitter's. It retrieves the Transmitter Configuration Metadata from that Issuer and the JWK Set from the `jwks_uri` the metadata names, never from the `iss` of the SET. Once the signature verifies, `setIssuerViolation` in `receiver.go` compares the `iss` of the SET with the Issuer, and then with the `iss` of each of the receiver's stream configurations, as strings with no normalisation. A mismatch gets `invalid_issuer`, and `handlePush` in `receiver_service.go` answers HTTP 400.

`TestPushedSETNamingAnotherIssuerIsRefused` signs SETs with the Transmitter's key, addressed to the receiver, and pushes them. With an `iss` on another host, the Issuer with a trailing slash, the Issuer followed by `/ssf`, and the Issuer in upper case, each is answered 400 `invalid_issuer`. The SET that names the Transmitter's Issuer is answered 202.

There is no captured exchange. The built-in receiver takes a push only with the deployment's bearer token and validates only a SET signed with the Transmitter's key. A capture run holds neither, so the test above shows the refusal.
