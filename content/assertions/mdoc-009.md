---
id: mdoc-009
name: IACA link certificate generated and distributed at an IACA re-key
protocols:
  - oid4vci
  - oid4vp
use_cases:
  - credential-issuance
actors:
  - issuer
patterns:
  - signed-assertion
problem_domains:
  - verifiable-credentials
  - key-management
normative_level: SHOULD
normative_anchors:
  - rfc: ISO/IEC 18013-5
    sections: ["B.1.3"]
assertion_text: >-
  The IA should generate and distribute an IACA link certificate when
  doing an IACA re-key.
summary: When an issuing authority replaces its IACA root key, it publishes a link certificate so relying parties that trust the old root can accept the new one.
aliases:
  - iaca re-key
  - iaca root rotation
  - link certificate distribution
  - trust anchor rollover
---
## What this requires

ISO/IEC 18013-5 is not openly published, so this page quotes only the registry statement. When the issuing authority replaces its IACA root key it creates a link certificate, signed by the old root, and makes it available to relying parties. The same clause says the link certificate establishes a trust path from the old root certificate to the new one.

## Why it exists

This is ProtocolSoup's explanation of the consequence, not the standard's stated rationale. Readers hold IACA roots as configured trust anchors. Without a link certificate, every reader has to be given the new root out of band before the first credential chains to it, and any reader that was missed refuses valid credentials.

## What non-compliance looks like

An issuer generates a new root, starts issuing document signer certificates under it the same day, and publishes nothing. Readers that trust the old root refuse every new mdoc with a path validation error until someone reconfigures them.

## How ProtocolSoup tests it

The issuer generates the replacement root and its link certificate 180 days before the end of the current root's five-year usage period. From then it serves every current root at `/oid4vci/iaca/roots` and the link certificates at `/oid4vci/iaca/link-certificates`, and writes the roots to `iaca_root.pem` in its PKI store. No certificate chains to the new root until the usage period ends. The old root stays a trust anchor until it expires.

`TestIACARootIsReplacedWithALinkCertificate` checks that order and the link certificate. `TestIACARootsAndLinkCertificatesArePublished` fetches both documents before and after a re-key and checks each root's CRL. `TestNoGapAcrossYearsOfReplacement` walks twelve years a day at a time and asserts that every signer chains to a root that was already published a lead time earlier. No capture exists for this row: no request makes the issuer replace its root.
