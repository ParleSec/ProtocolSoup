---
id: scims-041
name: An address country is an ISO 3166-1 alpha-2 code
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
  - rfc: RFC 7643
    sections: ["4.1.2"]
assertion_text: >-
  country The country name component. When specified, the value MUST be in ISO
  3166-1 "alpha-2" code format [ISO3166]; e.g., the United States and Sweden
  are "US" and "SE", respectively.
summary: The country of a SCIM address is a two-letter ISO 3166-1 alpha-2 code, and a service provider refuses a country name or a three-letter code.
aliases:
  - addresses.country
  - ISO 3166-1 alpha-2
  - country code
  - invalidValue
---
## What this requires

RFC 7643 Section 4.1.2 defines the `country` sub-attribute of `addresses`: "country The country name component. When specified, the value MUST be in ISO 3166-1 "alpha-2" code format [ISO3166]; e.g., the United States and Sweden are "US" and "SE", respectively."

The definition calls it a name component, but the value is a code. A client that holds a country name or a three-letter code has to convert it before it sends the address. The rule applies only when the value is there, because the section says of `addresses` that "All sub-attributes are OPTIONAL." Upper and lower case are not a fault. The attribute is not case exact, and Section 7 says "If the attribute is case insensitive, the server MAY alter case for a submitted value." A value in the wrong format is not compatible with the resource schema, which RFC 7644 Table 9 answers with the `scimType` `invalidValue`.

## Why it exists

Country names vary by language, by spelling and by the list a source system ships with. A service provider that stores `Sweden` from one client and `SE` from another cannot filter on country, cannot apply a policy that depends on it, and passes the mixture on to the next system. A single two-letter code list gives both sides the same value for the same country. The check belongs at the service provider because the client that sent the wrong form is the only party able to correct it, and it learns of the fault only from the response.

## What non-compliance looks like

A client sends a POST to `/Users` with an address whose country is `Sweden`, and the service provider answers 201 and stores it. A downstream application that expects two letters then rejects the address or truncates it. A quieter fault is a service provider that checks only the length. It takes `ZZ`, which is assigned to no country, and the error surfaces much later and somewhere else.

## How ProtocolSoup tests it

`countryCode` in `values.go` upper-cases the value and looks for it in `countryCodes`, a list of the 249 officially assigned alpha-2 codes. An empty value passes, and anything not in the list is refused with 400 `invalidValue`. `checkUserValues` applies it to each address of a User sent with POST or PUT and of the result of a PATCH.

`TestAddressCountryIsAnAlpha2Code` sends four Users whose country is `USA`, `Sweden`, `ZZ` and `U`, and asserts 400 `invalidValue` for each. It then creates a User with two addresses, one with the country `se` and one with no country. It asserts 201, the country returned as `SE`, and both addresses kept. Last, it sends a PATCH that replaces the country of the work address with `Norway` and asserts 400 `invalidValue`.

The captured passing exchange is `country-as-an-alpha-2-code`. The conformance client creates a User with POST whose body has an address with the country SE. The service provider answers 201 and returns it. The captured failing exchange is `country-as-a-name`. The client sends a POST to `/Users` with an address whose country is the name Sweden, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request is not recorded and the access token is revoked afterwards.
