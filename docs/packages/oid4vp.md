# OID4VP (within protocolsoup-federation)

OpenID for Verifiable Presentations (OID4VP 1.0) verifier endpoints exposed by the federation service.

## Implementation Docs

- Backend protocol README: [`backend/internal/protocols/oid4vp/README.md`](../../backend/internal/protocols/oid4vp/README.md)

## Scope

- DCQL-first request contract; a `scope` value is an alias for one of four DCQL queries the verifier defines (OID4VP 1.0 Section 5.5), and the response is checked against the aliased query
- `direct_post` and `direct_post.jwt`; DC API code is scaffolding rather than conformance evidence
- SD-JWT VC, JWT VC, JSON-LD VC, and ISO `mso_mdoc` presentation formats

## Default presentation request

The default and canonical presentation request targets the ISO/IEC 18013-5 mobile driving licence (`mso_mdoc`, doctype `org.iso.18013.5.1.mDL`). An authorization request created without an explicit query receives this DCQL query. SD-JWT VC and the W3C formats remain selectable with explicit `dcql_query`.
- HAIP mode (`profile: "haip"`) enforcing the OpenID4VC High Assurance Interoperability Profile (HAIP 1.0)
- Signed request object generation (`typ=oauth-authz-req+jwt`) under `verifier_attestation`, `x509_san_dns` and `x509_hash`; unsigned Authorization Request parameters under `redirect_uri` (OID4VP 1.0 Section 5.9.3)
- Verifier policy evaluation (nonce, audience, expiry, holder binding)
- Policy denial handling with parameter-level diagnostics

Looking Glass exposes the two redirect flows listed below. The repository has
no browser Digital Credentials API executor. The hosted wallet harness accepts
`direct_post` / `direct_post.jwt` and publishes `/authorize` for HAIP
`direct_post.jwt` wallet handoff; `dc_api.jwt` remains deferred.

## Base URL

- Local: `http://localhost:8080/oid4vp`
- Mounted by plugin ID (`oid4vp`) in the core server.

## Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/request/create` | `POST` | Create an OID4VP Authorization Request: a signed request object, or `authorization_request_parameters` for an unsigned `redirect_uri` request |
| `/request/{requestID}` | `GET` | Retrieve a signed request object by URI; `404 invalid_request_uri` for an unsigned request |
| `/request/{requestID}` | `POST` | Retrieve a `request_uri_method=post` object, binding the first `wallet_nonce`; exact retries return the same JWT |
| `/verifier-attestation-ca.cer` | `GET` | Trust anchor of the Verifier Attestation issuer: one DER certificate, `application/pkix-cert` (RFC 2585) |
| `/request-signer-ca.cer` | `GET` | Trust anchor of the request-signing chain: one DER certificate, `application/pkix-cert` (RFC 2585). `404 not_found` when the configured chain ends below its root |
| `/response` | `POST` | Wallet submission endpoint; plain responses correlate by exact `state`, while encrypted HAIP responses select the ephemeral key by JWE `kid` and then require the decrypted `state` to match exactly. Returns `200 OK` with `{}` for the general profile. Under the HAIP profile the object carries `redirect_uri`: `/callback` at the origin of `response_uri`, with a fresh 256-bit Response Code as `response_code` in the fragment (OID4VP §8.2, HAIP §5.1). An Authorization Error Response (`error`, `state`, optional `error_description` and `error_uri`, no `vp_token`) is read from the form body under either response mode or from the encrypted `response`, recorded as the outcome of the request, and answered the same way (OID4VP §8.2, §8.3.1, §8.5). |
| `/result` | `POST` | Read the verifier policy result. The JSON body carries the `transaction_id` that `/request/create` returned and, once a `redirect_uri` was returned, the `response_code` from it. Status is `pending`, `awaiting_redirect`, `completed`, or `authorization_error` with the wallet's error parameters in `authorization_error`; a wrong `response_code` is `403 access_denied`. A result is released once, and the request is removed with it: a second read is `404 invalid_request` (OID4VP §13.3, §14.2, §14.3.3) |

## Real Execution Guarantees

- Request objects are signed with verifier keys and use the OID4VP `https://self-issued.me/v2` wallet audience, while VP and `direct_post.jwt` response signatures are validated against wallet keys.
- Authorization request nonces encode 32 cryptographically random bytes (256 bits), exceeding the OID4VP §5.2 minimum-entropy recommendation.
- `direct_post.jwt` responses are verifier-encrypted JWEs (ephemeral ECDH-ES advertised in `client_metadata.jwks`) whose JSON payload carries `vp_token` and `state` (OID4VP 1.0 Section 8.3). The HTTP form contains only `response`.
- Policy decisions are derived from actual VP token validation results, including per-format holder binding and issuer verification. The verifier consults no record of what an issuer issued. An SD-JWT VC requires an `x5c` chain rooted in `OID4VP_SD_JWT_TRUST_ANCHOR_PEM` or in the root the issuer of the same deployment persisted (SD-JWT VC draft 11 Section 3.5, HAIP 1.0 Section 6.1.1), and a leaf certificate that names an issuer other than `iss` is denied with `credential_issuer_untrusted`; when the leaf names no issuer, the result reports its subject as the issuer; an mdoc presentation requires the configured IACA root; a `jwt_vc_json` or `ldp_vc` credential requires the Credential Issuer of the same deployment as its issuer and a key that issuer publishes, and is otherwise denied with `credential_issuer_untrusted`. A `jwt_vc_json` Presentation is a VC Data Model 1.1 verifiable presentation in the JWT encoding (Section 6.3.1): the verifier retrieves the signing key from the holder DID in `iss`, never from the presentation, requires `typ`, if present, to be `JWT`, and accepts a credential only when its `credentialSubject.id` is that DID. For every format the `vp_token` must be the JSON object keyed by Credential Query `id` (OID4VP 1.0 Section 8.1), and each Presentation is verified as the format of the query it is keyed under, so one response can carry several formats. A DCQL Credential Query without a valid `id`, a `format` this verifier verifies or a `meta` object is refused when the request is created (Sections 6 and 6.1). A W3C credential's JSON-LD expanded types must satisfy `meta.type_values` (Appendix B.1.1), and a W3C Presentation must use an `alg`, proof type and cryptosuite the request's `vp_formats_supported` lists (Appendix B.1.3.1.3, B.1.3.2.3). `jwt_vc_json-ld` is refused in a DCQL query: OID4VP 1.0 Appendix B defines no such Credential Format Identifier. A Data Integrity proof on a credential is checked only under those published keys, never under a key the credential leads to. The holder's proof on a presentation is checked under the verification method it names, retrieved with the Controlled Identifiers v1.0 Section 3.3 algorithm for the `authentication` relationship; a method that is revoked or expired is refused. A holder verification method that is a `did:web` or `https` URL is retrieved over HTTPS from public addresses only, with each redirect checked the same way and the response limited to 1 MiB; a `did:jwk` or `did:key` method needs no request (VC Data Integrity 1.0 Section 5.14). A `did:key` or a `Multikey` verification method may carry an Ed25519, P-256 or P-384 public key (Controlled Identifiers v1.0 Section 2.2.2). Data Integrity processing loads no JSON-LD context from the network. A credential or presentation may name only the contexts held as local copies of the published files (`https://www.w3.org/2018/credentials/v1`, `https://w3id.org/security/data-integrity/v2`, `https://w3id.org/security/multikey/v1`, `https://w3id.org/security/jwk/v1`, `https://w3id.org/security/suites/ed25519-2020/v1` and `https://protocolsoup.com/oid4vci/contexts/university-degree/v1`); any other context, including an inline one, is refused, and a term no context defines or a relative identifier is refused with `DATA_LOSS_DETECTION_ERROR` (VC Data Integrity 1.0 Sections 2.4, 2.4.1 and 2.4.3). Certificate-backed HAIP `dc+sd-jwt` credentials carry an OAuth Token Status List; after the issuer signature is accepted, the verifier fetches that list and checks it with the same issuer key already bound to the credential (Token Status List §8.3 / §11.3).
- The default Client Identifier Prefix is `x509_hash`: HAIP 1.0 Section 5 obliges a wallet to accept it for signed requests, and a signed request has the `request_uri` that OID4VP 1.0 Section 5.7 recommends across devices. A wallet needs the CA of the verifier's request-signing certificate to accept it, and the verifier serves that certificate at `/request-signer-ca.cer`. No specification defines the download (HAIP 1.0 Section 3.4 leaves obtaining root certificates out of scope), and the certificate vouches only for requests this verifier signed.
- For `redirect_uri` client IDs, the `client_id` is `redirect_uri:` followed by the `response_uri`, and the request is not signed (OID4VP 1.0 Section 5.9.3). The create response carries `authorization_request_parameters` in place of `request` and `request_uri`, all verifier metadata is in `client_metadata`, and `request_uri_method` is refused with `invalid_request` (Section 5.1). The hosted wallet sends its response to the URI the `client_id` names and refuses a request object under this prefix with `invalid_request_object`.
- The verifier creates no request under the `decentralized_identifier` Client Identifier Prefix: it holds no DID key, and request creation answers `invalid_client`. The hosted wallet accepts that prefix from other verifiers by fetching the `did:web` document and verifying the request object signature with a key from it.
- For `verifier_attestation` client IDs, the verifier signs the request object with the key in the `cnf` claim of a Verifier Attestation JWT and carries that JWT in the `jwt` JOSE header. The attestation carries its issuer's certificate chain in `x5c`; the issuer publishes no metadata and no key set. The chain is generated at first start and kept under `{SHOWCASE_DATA_DIR}/oid4vp`.
- For `x509_san_dns` client IDs, the request object carries an `x5c` JOSE header with the leaf/intermediate chain, excluding the trust anchor. The wallet validates the PKIX chain, leaf SAN, response URI host, and JWT signature.
- For ISO `mso_mdoc` requests (DCQL `format: mso_mdoc`), the `vp_token` is a DCQL-keyed object of base64url CBOR `DeviceResponse` values. The verifier reconstructs the OID4VP 1.0 `OpenID4VPHandover` (Appendix B.2.6.1) from the request `client_id`, `nonce`, `response_uri`, and the RFC 7638 thumbprint of its response-encryption key, then verifies the document-signer chain to the combined configured and locally persisted IACA roots (`MDOC_IACA_ROOT_PEM`, `MDOC_IACA_ROOT_PEM_FILE`, and the issuer PKI store), the disclosed digests, `validityInfo`, and the detached `deviceSignature`. Annex B document-signer profile checks (CA=false, digitalSignature, mDL DS EKU) apply to IACA→DS chains; when IssuerAuth is signed by the configured trust anchor itself (self-signed trust-anchor-as-document-signer shape), those DS-only checks are skipped after path validation. For HAIP `trusted_authorities` (`type=aki`), a self-signed trust-anchor signer that omits AuthorityKeyIdentifier is matched by its SubjectKeyIdentifier. With `direct_post.jwt` the verifier provisions an ephemeral EC ECDH-ES key in `client_metadata.jwks` and decrypts the wallet's ECDH-ES + A128GCM/A256GCM JWE; the handover `jwkThumbprint` is bound to the encryption key (anti-substitution). HAIP provisions the same ECDH-ES response encryption for SD-JWT VC.
- Looking Glass includes security-warning evidence for denied presentations.

## HAIP mode and the W3C Digital Credentials API

- **HAIP mode** is opt-in per request via `profile: "haip"`. It *constrains* (it does not merely permit): in HAIP mode the verifier rejects out-of-profile choices — a scope alias instead of DCQL, an unencrypted response mode, or any signed-request Client Identifier Prefix other than `x509_hash` (the one HAIP mandates). HAIP / DC API sessions advertise both `A128GCM` and `A256GCM` in `encrypted_response_enc_values_supported`. Non-HAIP `direct_post.jwt` also provisions ECDH-ES (A128GCM) so Looking Glass SD-JWT presentations can omit sibling `state` per OID4VP §8.3.1.
- **`x509_hash` Client Identifier Prefix**: the `client_id` is `x509_hash:<base64url(SHA-256(leaf-cert-DER))>`; the request object carries `x5c` without the root trust anchor. When a persistence root is configured the signing certificate is reloaded across restarts.
- **AKI Trusted Authorities Query** (HAIP 1.0 Section 5; OID4VP 1.0 Section 6.1.1): in HAIP mode the verifier adds an `aki` Trusted Authorities Query to each `mso_mdoc` credential in the `dcql_query`, with the value set to the base64url `SubjectKeyIdentifier` of the configured IACA root. The verifier validates both the certificate path and that the document-signer certificate's Authority Key Identifier matches the query. A credential that already declares `trusted_authorities` is left untouched, and non-mdoc credentials are never modified.
- **W3C Digital Credentials API**: the repository contains handover and response-processing building blocks but does not invoke the browser API. Wallet `dc_api.jwt` remains deferred pending a native provider.
- **Wallet HAIP (`direct_post.jwt`)**: the hosted wallet (`https://wallet.protocolsoup.com/authorize`) supports HAIP `direct_post.jwt` for `sd_jwt_vc` and `iso_mdl` with `x509_hash` + signed `request_uri`. Additional request-object CAs may be configured via `WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM`. Per OID4VP §6.4.1, a matching credential query with absent/empty `claims` returns only mandatory presentation material (no SD-JWT disclosures; mdoc `issuerAuth`/`DeviceSigned` without selectively disclosable elements). Looking Glass HAIP on OID4VP issues the key-attested configuration of the selected format (`MobileDrivingLicenceMsoMdocHAIP` or `UniversityDegreeCredentialSDJWTHAIP`) then presents with `x509_hash`, DCQL, and encrypted `direct_post.jwt`. HAIP 1.0 Sections 4.4.1 and 4.5.1 apply to that issuance hop; Section 5 applies to the presentation. HAIP `dc+sd-jwt` DCQL requests the type-metadata VCT (`/oid4vci/credential-types/university-degree`) that HAIP issuance produces. Missing attestation material or `key_storage` that does not satisfy `key_attestations_required` is the issuer's HTTP 400, not a fallback to a general configuration.
- **DC API handover** (`OpenID4VPDCAPIHandover`, OID4VP 1.0 Appendix B.2.6.2) is a *distinct* SessionTranscript variant over `[origin, nonce, jwkThumbprint]` — not the redirect `OpenID4VPHandover` over `[client_id, nonce, jwkThumbprint, response_uri]`. The verifier selects it by invocation path.
- **Attestation**: HAIP 1.0 makes attestation *support* mandatory but leaves the wire format an Ecosystem extension point; no single attestation format is pinned, so none is required by the presentation profile. The `verifier_attestation` prefix remains available only outside HAIP mode.
- **POST request URI**: create the request with `request_uri_method: "post"`.
  `wallet_nonce` and `wallet_metadata` are optional form parameters (OID4VP 1.0
  §5.10). A POST without a nonce receives the request object as signed at
  creation and binds nothing. The first nonce received is signed into the
  returned request object, and any later fetch with a different nonce, or none,
  is rejected. Looking Glass exposes this under
  Advanced as a GET/POST selector; selecting POST also appends
  `request_uri_method=post` to the generated `openid4vp://` wallet-handoff
  deep link.

## Failure Semantics

- Contract violations (`dcql_query` together with `scope`): `invalid_request`
- A `scope` value the verifier does not define as an alias for a DCQL query: `invalid_scope`
- HAIP out-of-profile choice (in `profile: "haip"` mode): `invalid_request`
- Unknown, missing, or mismatched redirect-mode `state`: `invalid_request`
- Invalid `direct_post.jwt` / `dc_api.jwt` payload/signature/audience/expiry: `invalid_request`
- Verifier policy denial: response includes machine-readable reasons and check flags

## Demo Flow IDs

- `oid4vp-direct-post`
- `oid4vp-direct-post-jwt`
