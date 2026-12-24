---
id: oidr-044
name: The sector identifier file is validated at registration time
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
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["5"]
assertion_text: >-
  This MUST be validated at registration time; there is no requirement for the
  OP to retain the contents of this JSON file or to retrieve or revalidate its
  contents in the future.
summary: The sector identifier file is fetched and checked while the registration request is being answered. If it cannot be fetched, nothing is registered.
aliases:
  - sector_identifier_uri
  - registration time validation
  - outbound fetch
---
## What this requires

Section 5: "This MUST be validated at registration time; there is no requirement for the OP to retain the contents of this JSON file or to retrieve or revalidate its contents in the future."

The check happens before the Client Registration Response is sent. A registration is not accepted first and checked later, and a file the OpenID Provider cannot retrieve counts as one that did not validate.

This OpenID Provider keeps nothing of the file. A registration update is a registration of new values, so it fetches and checks again.

## Why it exists

Once a Client is registered for a sector, pairwise `sub` values are issued on that basis. A check that ran later would leave a window in which a Client holds a sector it has no right to.

## What non-compliance looks like

A server stores the `sector_identifier_uri`, returns 201, and fetches the file the first time a pairwise `sub` is needed, or never.

## How ProtocolSoup tests it

`handleRegister` and `handleUpdateRegisterClient` in `registration.go` call `validateSectorIdentifierDocument` before they store a Client, and it fetches the file through `guardedHTTPSGet`. `TestRegistrationFailsWhenTheSectorIdentifierDocumentIsNotValidated` registers with a `sector_identifier_uri` on a loopback, a private and a link-local address, which the guarded client refuses to connect to. Each is answered 400 `invalid_client_metadata` and nothing is registered. An update with such a URL is refused too and leaves the stored Client as it was.

The captured failing exchange is `sector-identifier-file-not-retrieved`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with subject_type pairwise and the sector_identifier_uri https://127.0.0.1/sector.json. The OpenID Provider opens no connection to a loopback address, so it cannot retrieve the file. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing. There is no passing exchange. A sector identifier file is fetched from the https URL the Client names when it registers. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from.
