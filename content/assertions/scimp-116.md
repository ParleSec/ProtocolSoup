---
id: scimp-116
name: A bearer token has a lifetime the service provider can check
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
  - bearer
problem_domains:
  - provisioning
  - authorization
related_concepts:
  - access-token
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["7.4"]
assertion_text: >-
  Bearer tokens MUST have a limited lifetime that can be determined directly
  or indirectly (e.g., by checking with a validation service) by the service
  provider.
summary: A bearer token accepted by a SCIM service provider has a limited lifetime that the service provider can determine, and an expired one is refused.
aliases:
  - expired access token
  - invalid_token
  - exp claim
  - bearer token lifetime
  - static SCIM token
---
## What this requires

RFC 7644 Section 7.4: "Bearer tokens MUST have a limited lifetime that can be determined directly or indirectly (e.g., by checking with a validation service) by the service provider."

There are two conditions. The token has to end, and the service provider has to be able to tell when. It can read the time from the token itself, as with the `exp` claim of a JWT, or ask the party that issued it. A service provider that meets the rule checks the lifetime on every request and refuses a token that is past it. A fixed secret with no expiry, entered once in the client's configuration, does not meet the rule.

## Why it exists

A bearer token works for whoever holds it, and the section opens with what that means here: the holder may be able "to potentially read, modify, or delete resources". A limited lifetime bounds the damage of a leak that nobody has noticed. The section states the effect: "By expiring tokens, clients are forced to obtain a new token (which usually involves re-authentication) for continued authorized access." A client whose registration has been withdrawn loses access when its last token ends, and no list of old tokens has to be hunted down.

## What non-compliance looks like

An administrator generates a token in the service provider's console and pastes it into the client. It has no expiry. Two years later it is still in a backup, a support ticket and the notes of someone who has left, and `GET /Users` with it still returns 200 and every account. In another form the token is a JWT with an `exp`, and the service provider checks the signature and never reads the claim.

## How ProtocolSoup tests it

`authorize` in `auth.go` runs ahead of every SCIM endpoint except `/ServiceProviderConfig`, and `authenticate` validates the token as a JWT access token of RFC 9068. The validation requires an `exp` claim and refuses a token whose `exp` has passed, then checks `typ`, `iss` and `aud`. A token the authorization server has revoked is refused as well when that server runs in the same process, or when introspection is configured. The service provider takes no static shared secret.

`TestAccessTokenThatFailsValidationIsRefused` sends `GET /scim/v2/Users` with eight tokens. One is signed correctly and expired a minute before. The others are a string that is not a JWT, a token signed by another key, an ID Token, tokens from another issuer and for another resource, a revoked token and a token bound to a key. Each must get 401, a `Bearer` challenge with the error `invalid_token`, and a body whose `status` is the string `401`.

The captured passing exchange is `token-with-an-expiry`. The conformance client retrieves a User it created. The access token in the `Authorization` header is a JWT whose `exp` claim gives the time its lifetime ends, which the service provider checked before it answered 200. The token request, set-up and clean-up are not recorded. There is no captured failing exchange: a token past its lifetime cannot be had for a capture without waiting the lifetime out, so the test above presents the expired one.
