---
id: oidr-037
name: A read does not change the Client's registered metadata
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: SHOULD NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.3"]
assertion_text: >-
  However, since Read operations are intended to be idempotent, the Client
  Read Request itself SHOULD NOT cause changes to the Client's registered
  Metadata values.
summary: Reading a registration leaves every registered value as it was, the secret and the Registration Access Token included.
aliases:
  - Client Read Request
  - registered Client Metadata
  - client_secret rotation
---
## What this requires

Section 4.3: "However, since Read operations are intended to be idempotent, the Client Read Request itself SHOULD NOT cause changes to the Client's registered Metadata values."

The sentence follows a note that some values, "including the client_secret value, might have been updated since the initial registration". Such updates happen by other means. The read reports them and causes none.

## Why it exists

If a read could change the secret, a Client could never read its registration without risking the credentials it is running on.

## What non-compliance looks like

A server issues a new `client_secret` whenever the registration is read and invalidates the old one. Every instance of the Client that still holds the old secret stops working.

## How ProtocolSoup tests it

The GET branch of `handleRegisterClient` in `registration.go` does not write to the Client store. `TestClientReadIsIdempotentAndReturnsAllRegisteredMetadata` takes a copy of the stored Client, reads the registration four times, and compares: the stored Client is unchanged, the secret in each read is the one first issued, and the same Registration Access Token works for every read.

The captured passing exchange is `client-read-leaves-the-secret-unchanged`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for a Client that authenticates with client_secret_basic, then sends a Client Read Request twice with the Registration Access Token it was issued. Both reads are answered 200, and both return the client_secret the registration issued. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what a Client Read Request leaves unchanged. No request a Relying Party sends is refused under it.
