# OpenID4VCI Protocol Implementation

A standards-aligned implementation of OpenID for Verifiable Credential Issuance (OID4VCI) with real credential issuance across multiple formats, proof validation, `c_nonce` freshness enforcement, and deferred issuance support.

## Overview

This implementation provides:

- **Pre-Authorized Code Issuance**: Wallet-first credential issuance without interactive OAuth authorization
- **Offer Transport Modes**: Both by-reference (`credential_offer_uri`) and by-value (`credential_offer`)
- **`tx_code` Enforcement**: Optional transaction code challenge in pre-authorized token exchange
- **Proof Validation**: JWT proof verification with required `typ=openid4vci-proof+jwt`
- **Nonce Freshness**: Runtime `c_nonce` issuance, rotation, and replay detection
- **Deferred Issuance**: `transaction_id` lifecycle with polling via `/deferred_credential`
- **Multi-Format Issuance**: `mso_mdoc` (ISO/IEC 18013-5 mDL), `dc+sd-jwt`, `jwt_vc_json`, `jwt_vc_json-ld`, and `ldp_vc` (W3C Data Integrity with `ecdsa-rdfc-2019` / `eddsa-rdfc-2022` cryptosuites)
- **Default Configuration**: the default and lead `credential_configurations_supported` entry is the mDL `mso_mdoc` (`MobileDrivingLicenceMsoMdoc`); a request that omits an explicit configuration receives the mDL, while SD-JWT VC (`UniversityDegreeCredential`) and the W3C formats remain selectable by naming their configuration
- **Authorization Code Issuance**: RFC 8414 Authorization Server metadata discovery of the mockidp-backed `/oidc/authorize` + `/oid4vci/token` endpoints
- **Sender-Constrained Access Tokens (RFC 9449 DPoP)**: opt-in per request via a `DPoP` proof header at the token endpoint, binding the issued access token to the proof's key (`cnf.jkt`, `token_type: DPoP`) — this issuer has no refresh grant, so DPoP binding applies only to the access token; enforced on the credential, deferred_credential, and notification endpoints when a token is bound, with an independent, per-role `DPoP-Nonce` challenge (RFC 9449 §8 and §9) that is off by default and on in the hosted deployment
- **HAIP Building Blocks**: OAuth 2.0 Attestation-Based Client Authentication at the token endpoint, OID4VCI 1.0 Appendix D key attestation on the proof JWT (per credential configuration), JWE-encrypted credential/deferred-credential responses, and DPoP sender-constraining — all opt-in via trust-anchor environment variables or request headers; a complete end-to-end HAIP wallet demo combining every building block at once is not implemented
- **Looking Glass Integration**: End-to-end event emission for each issuance phase

## Service Deployment

The OID4VCI implementation is mounted as plugin ID `oid4vci` in the backend protocol server.

- **Behind gateway** (recommended): `/oid4vci/*` exposed through the gateway
- **Standalone backend**: access OID4VCI endpoints directly on the backend service
- **VC image deployment**: included in `protocolsoup-vc` image for VC-focused environments

## File Structure

| File | Purpose |
|------|---------|
| `plugin.go` | Plugin lifecycle, route registration, flow definitions, issuer metadata helpers |
| `handlers.go` | Offer creation, token exchange, nonce handling, credential issuance, deferred polling |
| `authorization_server_metadata.go` | RFC 8414 Authorization Server metadata endpoint |
| `attestation_trust.go` | Shared PEM trust-anchor loading and `x5c` chain validation for client/key attestation |
| `client_attestation.go` | OAuth 2.0 Attestation-Based Client Authentication (`OAuth-Client-Attestation`/`-PoP`) validation |
| `key_attestation.go` | OID4VCI 1.0 Appendix D Key Attestation JWT validation |
| `credential_response_encryption.go` | JWE-encrypted Credential/Deferred Credential Response support |
| `registry.go` | Static credential configuration registry (formats, claims, key-attestation requirements) |
| `contracts.go` | Protocol contract guardrails (`tx_code`, proof requirements, offer envelope rules, key attestation) |
| `plugin_test.go` | OID4VCI behavior and regression tests |
| `haip_conformance_test.go` | AS metadata discovery, client attestation, key attestation, and encrypted-response regression tests |

## API Endpoints

### Metadata and Offer Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/.well-known/openid-credential-issuer/oid4vci` | Credential Issuer Metadata (OpenID4VCI 1.0 Section 12.2.2) |
| GET | `/.well-known/oauth-authorization-server/oid4vci` | Authorization Server metadata (RFC 8414 Section 3) |
| GET | `/.well-known/jwt-vc-issuer/oid4vci` | JWT VC Issuer Metadata (SD-JWT VC Section 5) |
| GET | `/.well-known/oauth-protected-resource/oid4vci` | RFC 9728 protected resource metadata: the `aud`, issuer and scopes of access tokens for the Credential Issuer |
| GET | `/oid4vci/.well-known/jwks.json` | RFC 8414 `jwks_uri` JWK Set (RSA/EC signing keys) |
| GET | `/oid4vci/jwks` | Alternate JWKS path |
| GET | `/oid4vci/credential-offer/{offerID}` | Resolve by-reference credential offer |
| POST | `/oid4vci/offers/pre-authorized` | Create pre-authorized offer (by reference) |
| POST | `/oid4vci/offers/pre-authorized/by-value` | Create offer with inline `credential_offer` |
| POST | `/oid4vci/offers/pre-authorized/deferred` | Create deferred-capable pre-authorized offer |

### Issuance Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/oid4vci/token` | Grant exchange (`pre-authorized_code` and `authorization_code`); accepts `OAuth-Client-Attestation`/`-PoP` headers |
| POST | `/oid4vci/nonce` | Issue a fresh `c_nonce` for active access token |
| POST | `/oid4vci/credential` | Validate proof and issue credential (or deferred transaction) |
| POST | `/oid4vci/deferred_credential` | Poll and complete deferred issuance |

## Supported Flows

| Flow ID | Name | Description |
|---------|------|-------------|
| `oid4vci-pre-authorized` | Pre-Authorized Code | Offer resolution, token exchange, proof-bound credential issuance |
| `oid4vci-pre-authorized-tx-code` | Pre-Authorized + `tx_code` | Same flow with mandatory transaction code |
| `oid4vci-deferred-issuance` | Deferred Issuance | Initial request returns `transaction_id`, then wallet polls |

## Protocol Contracts and Security Controls

### Offer and Grant Validation

- Exactly one of `credential_offer` or `credential_offer_uri` must be used
- `tx_code` is required when offer grants include a `tx_code` object
- Unknown/expired pre-authorized codes are rejected with `invalid_grant`

### Proof and Nonce Validation

- Proofs are required for credential requests
- Proofs use the OID4VCI 1.0 object keyed by proof type
- Proof JWT header `typ` must be `openid4vci-proof+jwt`
- Proof audience must target issuer, and proof nonce must match active `c_nonce`
- `c_nonce` is one-time and freshness-bound, with rotation between issuance steps

### Authorization Details and Notifications

- `openid_credential` authorization details are validated and bound through
  authorization code, access token, token-response `credential_identifiers`,
  and credential request
- Credential and deferred-credential responses return a `notification_id`
  bound to the issuing access token
- `/notification` validates the allowed event values, enforces access-token
  and DPoP binding, records real issuer state, emits Looking Glass evidence,
  and treats exact retries idempotently

### Credential Issuance Guarantees

- Issued VC output is generated by live signing logic, not static payloads
- A W3C credential (`jwt_vc_json`, `jwt_vc_json-ld`, `ldp_vc`) follows VC Data Model 1.1 and is bound to a DID. These configurations advertise `cryptographic_binding_methods_supported` `did:jwk` and `did:key` (OID4VCI 1.0 Section 12.2.4), the proof JWT names the wallet's key with a `kid` that is a DID URL of one of those methods (Appendix F.1), and the credential's `credentialSubject.id` is that DID. A proof that carries the key in `jwk`, or a `kid` of another DID method, is refused for them with `invalid_proof`. A `jwt_vc_json` or `jwt_vc_json-ld` credential is the JWT encoding of Section 6.3.1: header `typ` is `JWT`, and the claims are `iss`, `sub` (the same DID), `nbf`, `exp` and `vc`, which holds `@context`, `type` and `credentialSubject`. All three formats name the contexts `https://www.w3.org/2018/credentials/v1` and `https://protocolsoup.com/oid4vci/contexts/university-degree/v1` and the types `VerifiableCredential` and `UniversityDegreeCredential`.
- An `ldp_vc` also names `https://w3id.org/security/data-integrity/v2`, which defines its proof, and the `credential_definition.@context` of its configuration lists all three, so the metadata describes the credential the wallet receives (Appendix A.1.2.1). The issuer serves the university degree context at `/oid4vci/contexts/university-degree/v1`. Every member of the credential is defined by one of the three, so the Data Integrity proof covers every claim and a document with a term no context defines is not signed (VC Data Integrity 1.0 Section 2.4.3). The credential carries no `credentialStatus`, because the issuer keeps no status for this format. An `ldp_vc` issued by an earlier release carries terms no context defines and is refused on presentation.
- An SD-JWT VC (`dc+sd-jwt`) names its subject in `sub` with the Mock IdP user id the grant was issued for, the same value the Mock IdP puts in an ID Token's `sub` (SD-JWT VC draft 11 Section 3.2.2.2: "The Issuer MAY use it to provide the Subject identifier known by the Issuer. There is no requirement for a binding to exist between sub and cnf claims."). The holder's key is in `cnf`; `sub` is not a DID and nothing binds it to that key. The offer-creation response and the token events name the same user as `wallet_user_id`.
- Credential response format matches the negotiated `credential_configuration_id`: `mso_mdoc` (ISO/IEC 18013-5 mDL as base64url CBOR `IssuerSigned`, the default), `dc+sd-jwt` (SD-JWT VC with selective disclosures), `jwt_vc_json` / `jwt_vc_json-ld` (JWT-encoded W3C VCs), or `ldp_vc` (W3C Data Integrity proofs with URDNA2015 canonicalization)
- Credential Requests accept up to `batch_credential_issuance.batch_size` (20)
  JWT proofs in one request; each proof issues one copy of the same Credential
  Dataset bound to that proof key. Non-JWT proof types are not advertised.
  Credential Requests may also be a compact ECDH-ES JWE using
  `credential_request_encryption`.
- Authorization-code, nonce, and deferred-transaction redemption is atomic;
  conflicting credential-notification lifecycle events are rejected
- The issuer keeps no issued Credential, issuer signature or holder key after
  the Credential Response (OID4VCI 1.0 Sections 15.3 and 15.4.1). A deferred
  Credential waits in its transaction until the wallet collects it, or for 30
  minutes after it became ready

### HAIP Controls (opt-in, trust-anchor-gated)

These are API-level building blocks covered by backend regression tests.
Named certified ProtocolSoup versions and OID4VCI profiles are listed on
https://protocolsoup.com/trust#conformance. The current Looking Glass/wallet executors
do not drive the client-attestation, key-attestation, DPoP proof, and
encrypted-credential-request material together in one end-to-end HAIP demo.

- **Client attestation**: `OAuth-Client-Attestation` + `OAuth-Client-Attestation-PoP` headers at `/oid4vci/token` are validated end-to-end when `OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM` is configured — attestation `x5c` chain, `sub`/`exp`/`cnf.jwk`, PoP signature (against `cnf.jwk`), `aud`/`jti`/`iat`, and single-use `jti` replay protection. Presenting either header at all makes attestation the authentication verdict; a failure is never downgraded to `client_secret`/public-client auth. Unset trust anchor means the issuer accepts none.
- **Key attestation**: credential configurations with `RequireKeyAttestation` (e.g. `MobileDrivingLicenceMsoMdocHAIP`) require a `key_attestation` JOSE header on the proof JWT, validated against `OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM` — `x5c` chain, `iat`/`exp`/`attested_keys`, optional `nonce` match against the active `c_nonce`, and that the proof's JOSE-header `jwk` is among `attested_keys` and meets any required `key_storage`/`user_authentication` level.
- **Encrypted responses**: a `credential_response_encryption` object on the Credential or Deferred Credential Request is validated against advertised `alg_values_supported`/`enc_values_supported` (`ECDH-ES`; `A128GCM`/`A256GCM`) and, when valid, the response is returned as a compact JWE instead of JSON. That includes the deferred `202` that reports the Credential is not ready yet (OID4VCI 1.0 §9.2). The request carrying the object must itself be an encrypted `application/jwt` request; a plaintext one is refused with `invalid_encryption_parameters` (§8.2 / §9.1).
- **Proof `iss`**: the access token records the `client_id` it was issued to, empty for a pre-authorized Token Request sent without one (anonymous access). A proof `iss` must be omitted on an anonymous token and must equal the `client_id` otherwise (Appendix F.1). The Credential subject always comes from the access token, never from the proof.
- **DPoP sender-constraining (RFC 9449)**: a `DPoP` proof header on the token request binds the issued access token to the proof's key via `cnf.jkt`, with `token_type: DPoP`. The `authorization_code` grant also issues a refresh token; under Client Attestation that refresh token is bound to the Client Instance Key (OAuth2-ATCA §10.3) and not to the DPoP key (so FAPI2 may rotate the DPoP key on refresh). Without attestation, a DPoP-bound public-client refresh token stays bound to the proof key (RFC 9449 §5). Refresh tokens themselves are not rotated (FAPI2 SP Final §5.3.2.1-9). Client Attestation PoP jti values are committed only after DPoP validation so a use_dpop_nonce challenge can be retried with the same attestation PoP. Pre-authorized code grants still do not issue refresh tokens. A DPoP-bound access token is then rejected at `/oid4vci/credential`, `/oid4vci/deferred_credential`, and `/oid4vci/notification` unless presented as `Authorization: DPoP <token>` with a matching, unreplayed proof — presenting it as a bare bearer token fails outright. An independent `DPoP-Nonce` challenge runs at the PAR and token endpoints (`SHOWCASE_DPOP_NONCE_REQUIRED`, RFC 9449 §8) and, as a separate nonce space, at the resource endpoints (`SHOWCASE_DPOP_RESOURCE_NONCE_REQUIRED`, §9), even though both roles run in this same process. Both default to off and are on in the hosted deployment. The Nonce Endpoint takes no access token. This issuer's own RFC 8414 metadata advertises `dpop_signing_alg_values_supported` for the accepted proof algorithms (RS256, ES256, EdDSA). Opaque/reference access tokens cannot be bound; only JWT access tokens can.

## Error Semantics

| Error | Typical Trigger |
|-------|-----------------|
| `invalid_request` | Missing/malformed required parameters, a missing `tx_code` the offer requires, or a `tx_code` that was not expected |
| `unsupported_grant_type` | Unsupported `grant_type` at token endpoint |
| `invalid_grant` | Unknown/expired pre-authorized code or wrong `tx_code` |
| `invalid_token` | Missing/expired access token |
| `invalid_proof` | Missing or invalid proof JWT |
| `invalid_nonce` | Stale, reused, or mismatched nonce |
| `invalid_credential_request` | Missing/malformed Credential Request parameters, or configuration not authorized for the access token |
| `unknown_credential_configuration` | `credential_configuration_id` absent from issuer metadata (evaluated before identifier-shape rules) |
| `unknown_credential_identifier` | `credential_identifier` unknown or not bound to the access token |
| `invalid_transaction_id` | Unknown or already used deferred transaction. A transaction that is not ready is not an error: HTTP 202 with the same `transaction_id` and an `interval` |
| `invalid_client` | Client attestation presented but invalid/expired/untrusted, missing trust anchor, replayed PoP `jti`, or `client_id` mismatch with the attested `sub` |
| `invalid_encryption_parameters` | Unsupported `credential_response_encryption.jwk.alg` or `.enc`, or `credential_response_encryption` in a plaintext request |

## Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `SHOWCASE_BASE_URL` | Public base URL used in issuer metadata | `http://localhost:8080` |
| `SHOWCASE_DATA_DIR` | Durable state root for wallet credential persistence | (unset) |
| `SHOWCASE_MDOC_PKI_PATH` | Persistent store directory for the `mso_mdoc` issuer PKI and the separate Credential Request decryption key (`credential_request_encryption_key.pem`) | `{DataDir}/mdoc` (else ephemeral) |
| `MDOC_ISSUER_COUNTRY` | Two-letter country code for the `mso_mdoc` issuer PKI certificate subjects | `US` |
| `MDOC_ISSUER_ORG` | Organization name for the `mso_mdoc` issuer PKI certificate subjects | `ProtocolSoup` |
| `OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM` | PEM CA trust anchor for OAuth 2.0 Attestation-Based Client Authentication `x5c` chains | (unset — attestation-based auth refused) |
| `OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM` | PEM CA trust anchor for OID4VCI 1.0 Appendix D Key Attestation `x5c` chains | (unset — key-attestation-required configurations refuse all credential requests) |
| `OAUTH2_REPLAY_REDIS_URL` | Shared Redis URL backing this issuer's RFC 9449 DPoP proof `jti` replay store (distinct key prefix/instance from the oauth2 plugin's `private_key_jwt` assertion replay store) | In-memory in development/tests |
| `SHOWCASE_DPOP_NONCE_REQUIRED` | Enables the RFC 9449 §8 nonce challenge at this issuer's own `/oid4vci/token` and `/oid4vci/par` (on in the hosted deployment) | `false` |
| `SHOWCASE_DPOP_RESOURCE_NONCE_REQUIRED` | Enables the RFC 9449 §9 nonce challenge, as a separate nonce space, at `/oid4vci/credential`, `/oid4vci/deferred_credential`, and `/oid4vci/notification` (on in the hosted deployment) | `false` |

When `SHOWCASE_DATA_DIR` is configured, the issuer persists its PKI under
`mdoc/` (unless `SHOWCASE_MDOC_PKI_PATH` names another directory). It writes
the next document signer there a day before the current certificate has less
than an MSO's validity (180 days) left, and the next IACA root with its link
certificate 180 days before the current root's five-year usage period ends.
It persists no issued Credential.

## Development Notes

- The OID4VP verifier shares no state with this issuer. It validates what this issuer signs as it would any issuer's credential: by the root certificate this issuer persists and the key set it publishes
- Looking Glass events for offer creation, token exchange, proof checks, and issuance are emitted from real handler execution
- `tx_code` values are cryptographically random 6-digit numeric codes generated per offer, delivered out-of-band through the offer response, and compared in constant time at the token endpoint

## Specifications

- OpenID for Verifiable Credential Issuance 1.0
- OAuth 2.0 Authorization Framework (grant/token semantics)
- RFC 8414 OAuth 2.0 Authorization Server Metadata
- OAuth 2.0 Attestation-Based Client Authentication (draft-ietf-oauth-attestation-based-client-auth)
- OID4VCI 1.0 Appendix D Key Attestation
- High Assurance Interoperability Profile (HAIP) 1.0
- SD-JWT VC profile (`dc+sd-jwt` selective disclosure)
- W3C Verifiable Credentials Data Model 1.1 (`jwt_vc_json`, `jwt_vc_json-ld`, `ldp_vc`)
- W3C VC Data Integrity 1.0 (`ldp_vc` with `ecdsa-rdfc-2019` and `eddsa-rdfc-2022` cryptosuites)
