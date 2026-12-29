---
id: scimp-113
name: userName is compared by the PRECIS rules
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: MUST
normative_anchors:
  - rfc: RFC 7644
    sections: ["5"]
assertion_text: >-
  Before comparing or evaluating the uniqueness of a "userName" or "password"
  attribute, service providers MUST use the preparation, enforcement, and
  comparison of internationalized strings (PRECIS) preparation and comparison
  rules described in Sections 3 and 4, respectively, of [RFC7613], which is
  based on the PRECIS framework specification [RFC7564].
summary: A service provider prepares userName values by the PRECIS rules of RFC 7613 before it compares them or tests them for uniqueness.
aliases:
  - PRECIS
  - userName uniqueness
  - RFC 7613 UsernameCaseMapped
  - fullwidth characters in userName
---
## What this requires

RFC 7644 Section 5: "Before comparing or evaluating the uniqueness of a "userName" or "password" attribute, service providers MUST use the preparation, enforcement, and comparison of internationalized strings (PRECIS) preparation and comparison rules described in Sections 3 and 4, respectively, of [RFC7613], which is based on the PRECIS framework specification [RFC7564]."

A service provider does not compare the bytes the client sent. It puts both values through a PRECIS profile and compares the results. RFC 7613 has two profiles for usernames, one that maps case and one that preserves it. RFC 7643 Section 4.1.1 points to the first when it says of `userName`: "This attribute is REQUIRED and is case insensitive." Under that profile fullwidth characters are mapped to their ordinary forms, letters are lowercased and the string is normalised. A string the profile does not allow, such as one with a space in it, has no prepared form.

ProtocolSoup does not keep a `password`, so only `userName` is compared.

## Why it exists

Section 5 states the aim: "To increase the likelihood that the input and comparison of usernames and passwords will work in ways that make sense for typical users throughout the world, there are rules for preparing, enforcing, and comparing internationalized strings that represent usernames and passwords." One name can be typed as several sequences of code points: another case, a fullwidth form, a composed or decomposed accent. RFC 7643 says of `userName` "This identifier MUST be unique across the service provider's entire set of Users." That promise is empty if two spellings of one name count as two names.

## What non-compliance looks like

A service provider lowercases ASCII letters and compares bytes. A `POST /Users` whose `userName` begins with a fullwidth letter is answered 201 although the same name in ordinary letters is taken. Two accounts now look alike to an administrator and to the person signing in, and a client that searches for the user finds one of them or the other.

## How ProtocolSoup tests it

`userNameKey` in `storage.go` prepares a value with the UsernameCaseMapped profile. `userNameInUse` prepares the new name and every stored one and compares the results, for both a create and an update. A match is answered 409 with the `scimType` `uniqueness`, and a name the profile does not allow is answered 400 `invalidValue`.

`TestUserNameIsUniqueWithoutRegardToCase` creates a User named `Resource.Test@example.com`. A second create with `resource.test@EXAMPLE.com` must get 409 `uniqueness`, and so must a third that writes the first word of the name in fullwidth characters. A fourth with the name `resource test`, which has a space, must get 400 `invalidValue`.

The captured failing exchange is `user-name-in-another-width`. The conformance client sends a POST to `/Users` with the `userName` of a User it created beforehand, with its first letter written as a fullwidth character. Prepared by the PRECIS rules the two are the same, and the service provider answers 409 with the `scimType` `uniqueness`. The token request, set-up and clean-up are not recorded. There is no captured passing exchange. The requirement says how two values are compared, and the exchange that shows it is the refusal of a `userName` found equal to one in use.
