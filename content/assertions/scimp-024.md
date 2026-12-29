---
id: scimp-024
name: An ordering operator on a Boolean or Binary attribute is refused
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
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2.2"]
assertion_text: >-
  Boolean and Binary attributes SHALL cause a failed response (HTTP status
  code 400) with "scimType" of "invalidFilter".
summary: A filter that applies gt, ge, lt or le to a Boolean or Binary attribute is answered with HTTP 400 and scimType invalidFilter.
aliases:
  - gt on a Boolean attribute
  - invalidFilter
  - active gt true
  - ordering operators in a SCIM filter
---
## What this requires

RFC 7644 Section 3.4.2.2 lists the attribute operators in Table 3. The Behavior cell of each of the four ordering operators, `gt`, `ge`, `lt` and `le`, closes with the same sentence: "Boolean and Binary attributes SHALL cause a failed response (HTTP status code 400) with "scimType" of "invalidFilter"."

The cells first say what ordering means for the types that have one: "For string attribute types, this is a lexicographical comparison, and for DateTime types, it is a chronological comparison." Integers are compared by numeric value. Boolean and Binary are the two types the cells rule out. A service provider that meets `active gt true` has to refuse the whole request with 400 and the `scimType` `invalidFilter`. It does not treat the expression as false and return an empty list.

## Why it exists

Neither type has an order the RFC defines. One implementation might place `true` above `false`, another might compare the literals as strings, and a third might compare Base64 text where a client meant the decoded bytes. Each would return a different set of Users for the same filter. The fixed error removes the guess. It also separates two answers a client must not confuse: a 200 with `totalResults` 0 says that no resource matched, and a 400 says that the question had no meaning.

## What non-compliance looks like

A client sends `GET /Users?filter=active gt false`, meaning to list the active accounts. The service provider compares the values as strings, or finds the operator inapplicable and quietly evaluates the expression to false. It answers 200 with a `ListResponse` whose `totalResults` is 0. The client reads that as a directory with no active accounts and acts on it, for example by creating Users that exist.

## How ProtocolSoup tests it

`checkComparison` in `filter.go` looks at the attribute's type before any values are compared. For a `boolean` or `binary` attribute with `gt`, `ge`, `lt` or `le` it returns an error that names the attribute, its type and the operator. `check` in `query.go` turns that error into 400 `invalidFilter`. `answerQuery` in `handlers.go` calls it before any resource is read, and it works from the filter and the schema alone. The answer is therefore the same whether or not a resource has a value to compare, and an expression inside square brackets is checked in the same way.

`TestInvalidFiltersAreRefused` in `query_test.go` sends thirty-four filters to `GET /Users`. Four of them are this case: `active gt true` and `active le false` for a Boolean attribute, and `x509Certificates gt "a"` and `x509Certificates[value ge "a"]` for a Binary one. For each it asserts status 400, `scimType` `invalidFilter`, a `status` member with the string value `400`, and a `detail` that is not empty. The test then deletes every Group and sends `GET /Groups` a filter that compares `displayName` with a number. That is refused with 400 `invalidFilter` too, though there is no Group to compare.

There are two captured failing exchanges. In both, the conformance client acts as a provisioning client with an access token for the seeded SCIM client. In `greater-than-on-a-boolean` it sends a query whose filter applies `gt` to `active`, a Boolean attribute, and the service provider answers 400 with the `scimType` `invalidFilter`. In `greater-than-on-a-binary-in-brackets` the filter applies `gt` to the value of `x509Certificates`, a Binary attribute, inside square brackets. No User the client can see has a certificate, and the service provider answers 400 with the `scimType` `invalidFilter` all the same. The token requests are not recorded, and the access tokens are revoked afterwards. There is no captured passing exchange. The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal, and the failing exchanges are that response.
