---
id: mdoc-008
name: IACA link certificate profile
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
normative_level: SHALL
normative_anchors:
  - rfc: ISO/IEC 18013-5
    sections: ["B.1.1"]
assertion_text: >-
  If an IACA link certificate is created, it shall use the IACA link
  certificate profile as defined in B.1.3.
summary: A link certificate is signed by the old IACA root key over the new root's name and key, as a CA certificate with pathLenConstraint 0 that expires no later than the old root.
aliases:
  - iaca link certificate
  - link certificate profile
  - iaca re-key
  - root rollover
---
## What this requires

ISO/IEC 18013-5 is not openly published, so this page quotes only the registry statement. The profile is Table B.2 of the standard. In it the link certificate's issuer is the old IACA root's subject and the old root's key signs it. Its subject and subject public key info are the new root's. Its authority key identifier is the old root's subject key identifier. Its key usage is `keyCertSign` and `cRLSign`, its basic constraints are CA with `pathLenConstraint` 0, it carries a CRL distribution point and an `issuerAltName`, and its `notAfter` is no later than the old root's.

## Why it exists

This is ProtocolSoup's explanation of the consequence, not the standard's stated rationale. A relying party that trusts the old root needs a way to learn that a new key speaks for the same issuing authority. A certificate in a fixed profile lets it check that claim with the key it already trusts, and nothing else.

## What non-compliance looks like

An issuer signs the link certificate with the new root's key, or gives it the old root's key as subject. It then proves nothing to a relying party that trusts only the old root. Another fault is a `notAfter` later than the old root's: the link would claim a trust path after the key that vouches for it has expired.

## How ProtocolSoup tests it

`buildIACALinkCertificate` in `backend/internal/mdoc/pki.go` builds the certificate when the issuer generates a replacement root. `TestIACARootIsReplacedWithALinkCertificate` brings the PKI to the start of the root's lead time and checks each field named above against the two roots. It then checks that a certificate the new root issued does not verify against the old root alone, that the link certificate validates against the old root, and that the certificate verifies once the new root is accepted.

The link certificate has the same issuer and subject name, which RFC 5280 Section 4.2.1.9 leaves out of the old root's `pathLenConstraint`. The test uses it to authenticate the new root, not as an intermediate in a chain. No capture exists for this row: no request makes the issuer replace its root.
