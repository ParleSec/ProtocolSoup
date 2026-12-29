---
id: mdoc-007
name: MSO signed date within the document signer certificate validity period
protocols:
  - oid4vci
  - oid4vp
use_cases:
  - credential-issuance
  - credential-presentation
actors:
  - issuer
  - wallet
  - verifier
patterns:
  - signed-assertion
problem_domains:
  - verifiable-credentials
  - key-management
normative_level: SHALL
normative_anchors:
  - rfc: ISO/IEC 18013-5
    sections: ["9.3.1"]
assertion_text: >-
  The mdoc reader shall perform the following or functionally equivalent
  steps to verify that the received data is authentic and valid. [...]
  5. Validate the elements in the ValidityInfo structure, i.e. verify
  that: [...] the 'signed' date is within the validity period of the
  certificate in the MSO header,
summary: A reader refuses an mdoc whose MSO signed date is before the notBefore or after the notAfter of the certificate that signed IssuerAuth, even when every signature verifies.
aliases:
  - mso signed date
  - validityInfo signed
  - document signer certificate validity
  - signed before notBefore
---
## What this requires

ISO/IEC 18013-5 is not openly published, so this page quotes only the registry statement. The MSO's `validityInfo.signed` is compared with the validity period of the certificate that signed `IssuerAuth`, the leaf of the COSE `x5chain` header. A `signed` date earlier than that certificate's `notBefore`, or later than its `notAfter`, fails the check. This is separate from the two checks against the current time, on `validFrom` and `validUntil`, which follow it in the same step.

The requirement binds the reader, and it constrains the issuer: an issuer that writes a `signed` date outside its own document signer certificate's validity period produces mdocs that a conforming reader refuses.

## Why it exists

This is ProtocolSoup's explanation of the consequence, not the standard's stated rationale. Certificate path validation asks whether the certificate is valid now. This check asks whether the certificate was valid when the issuer says it signed. Without it, a key could vouch for an MSO dated to a time its certificate does not cover.

## What non-compliance looks like

An issuer rounds `signed` down for unlinkability, for example to the start of the UTC day, and its document signer certificate was created later that day. `signed` is then hours before `notBefore`. Every signature verifies and the MSO is inside `validFrom` and `validUntil`, yet a conforming reader refuses the mdoc. A reader that skips the check accepts it and hides the issuer's fault.

## How ProtocolSoup tests it

`VerifyIssuerSigned` calls `validateSignedWithinCertificate` with the `x5chain` leaf it validated, and treats both ends of the validity period as inclusive. The hosted wallet runs it before storing an issued `mso_mdoc`, and the verifier runs it on every presented document. The issuer rounds `signed` down to the start of the UTC day, so its PKI sets the `notBefore` of the IACA and document signer certificates 24 hours before they are generated: a certificate created today is already valid at today's first instant.

`TestVerifyIssuerSignedRejectsSignedOutsideCertificateValidity` verifies an mdoc signed inside the period, asserts that one signed before `notBefore` is refused for that reason while its `validFrom` and `validUntil` are current, and checks both edges and a date after `notAfter` on the helper. `TestDocumentSignerCertificateCoversRoundedSignedTime` asserts that a document signer certificate generated now is valid at the earliest rounded `signed` time the issuer can write, and that the IACA is valid no later than it. No listed test presents an mdoc signed after `notAfter` through `VerifyIssuerSigned`, because path validation refuses an expired certificate first.
