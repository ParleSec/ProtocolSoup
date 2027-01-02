---
id: haip-vp-002
name: SD-JWT VC issuer signature validated through its x5c chain
protocols:
  - oid4vp
use_cases:
  - credential-presentation
actors:
  - verifier
  - issuer
patterns:
  - signed-assertion
problem_domains:
  - verifiable-credentials
  - key-management
related_concepts:
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: HAIP 1.0
    sections: ["6.1.1"]
assertion_text: >-
  This specification mandates the support for X.509 certificate-based key
  resolution to validate the issuer signature of an SD-JWT VC. This MUST be
  supported by all entities (Issuer, Wallet, Verifier). The SD-JWT VC MUST
  contain the credential issuer's signing certificate along with a trust
  chain in the x5c JOSE header parameter as described in section 3.5 of
  [I-D.ietf-oauth-sd-jwt-vc]. The X.509 certificate of the trust anchor
  MUST NOT be included in the x5c JOSE header of the SD-JWT VC.
summary: The verifier accepts an SD-JWT VC only when its x5c chain validates to a trust anchor the verifier holds, whoever issued it.
aliases:
  - sd-jwt vc x5c trust anchor
  - sd-jwt vc issuer trust
  - issuer certificate key resolution
---
## What this requires

HAIP 1.0 Section 6.1.1 states: "This specification mandates the support for X.509 certificate-based key resolution to validate the issuer signature of an SD-JWT VC." It goes on: "The SD-JWT VC MUST contain the credential issuer's signing certificate along with a trust chain in the x5c JOSE header parameter as described in section 3.5 of [I-D.ietf-oauth-sd-jwt-vc]. The X.509 certificate of the trust anchor MUST NOT be included in the x5c JOSE header of the SD-JWT VC."

For a verifier this means the issuer's public key comes from the leaf certificate in the issuer-signed JWT's `x5c` header. That key is used only after the chain has been validated to a root the verifier already trusts. A credential whose chain does not reach one of those roots is not accepted.

Section 3.5 of the SD-JWT VC draft says who issued such a credential: "In this case, the Issuer of the Verifiable Credential is the subject of the end-entity certificate." The `iss` claim identifies the Issuer only when that certificate names it.

## Why it exists

HAIP does not give a reason in the text. Without this rule, an SD-JWT VC that carries its own `x5c` would describe its own trust: any party could mint a certificate, sign a credential with it, and present it. Validating the chain to an anchor chosen by the verifier's operator turns "this credential is signed" into "this credential is signed by an issuer this verifier trusts".

## What non-compliance looks like

A verifier takes the leaf key from `x5c` and checks the JWT signature, but never validates the chain. A self-made issuer then passes. Another verifier validates the chain and then reports `iss` as the Issuer without comparing it to the certificate, so any holder of a certificate under a trusted root can name someone else. A softer failure is a verifier that accepts an `x5c` whose last entry is the self-signed root and builds trust from that root instead of from its own store.

## How ProtocolSoup tests it

Every presented `dc+sd-jwt` credential takes the same path, including one ProtocolSoup's own issuer signed. The issuer keeps no record of what it issued for the verifier to consult. The verifier's trust anchors are the roots in `OID4VP_SD_JWT_TRUST_ANCHOR_PEM` or `OID4VP_SD_JWT_TRUST_ANCHOR_PEM_FILE`, plus the root certificate the issuer of the same deployment persisted under `SHOWCASE_MDOC_PKI_PATH` or `{SHOWCASE_DATA_DIR}/mdoc`. `sdJWTIssuer` parses `x5c` and rejects an empty array. It rejects any self-signed CA certificate in the array with "issuer x5c must exclude the trust anchor", then validates the chain against that pool at the current time. The leaf key is then used to verify the issuer signature. Any failure on this path, including a verifier that holds no trust anchor at all, is reported as `credential_signature_invalid`. Intermediates after the leaf are accepted; only the anchor is refused.

`CertificateIssuer` then compares the leaf's subjectAltName with `iss`. A URI entry has to equal `iss`. A leaf with DNS names and no URI has to name the host of an `https` `iss`. A leaf that names another issuer is denied with `credential_issuer_untrusted`. A leaf with neither kind of name is accepted, and the result reports the certificate's subject as the Issuer.

`TestSDJWTIssuerRequiresTrustedLeafOnlyX5C` configures a root pool and signs an SD-JWT VC with a leaf-only `x5c`. It asserts that the resolved key verifies the credential. It then signs one with `[leaf, root]` and asserts an error containing "exclude the trust anchor", checks the same credential against a pool holding a different root, and checks it against a verifier with no pool. `TestDirectPostPolicyDeniesSDJWTWithoutIssuerCertificateChain` presents an SD-JWT VC with no `x5c` to the verifier's response endpoint and asserts the policy reason `credential_signature_invalid`. `TestDirectPostPolicyBindsSDJWTIssuerToItsCertificate` presents one signed under a certificate that names `iss`, one that names another host and one that names none, and asserts the decision and the reported Issuer. `TestCertificateIssuer` covers the comparison itself.

The captured passing exchange is the conformance client obtaining an SD-JWT VC from the issuer, reading the `x5c` header of its issuer-signed JWT to check that the signing certificate comes first and that no certificate in it is self-signed, and presenting the credential in an encrypted response to a HAIP request. The verifier allows it. The failing exchange is the conformance client presenting an SD-JWT VC it signed under a certificate authority it created itself, with the root left out of `x5c`. The chain reaches no trust anchor of the verifier, and the verifier denies it with `credential_signature_invalid`.
