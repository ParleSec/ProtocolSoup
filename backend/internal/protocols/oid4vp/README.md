# OpenID4VP Protocol Implementation

A standards-aligned implementation of OpenID for Verifiable Presentations (OID4VP) with signed request objects, unsigned `redirect_uri` requests, `direct_post` / `direct_post.jwt`, backend W3C Digital Credentials API (`dc_api.jwt`) processing, HAIP mode enforcement, verifier policy evaluation, and DCQL-based credential contract validation.

## Overview

This implementation provides:

- **Authorization Request Creation**: signed request objects with `typ=oauth-authz-req+jwt`, or unsigned Authorization Request parameters under the `redirect_uri` Client Identifier Prefix (OID4VP 1.0 Section 5.9.3)
- **DCQL-First Contracts**: Enforces `dcql_query` xor `scope`; a `scope` value is an alias for a DCQL query this verifier defines (OID4VP 1.0 Section 5.5)
- **Default Presentation Request**: the canonical request targets the mDL (`mso_mdoc`, doctype `org.iso.18013.5.1.mDL`) when no explicit `dcql_query`/`scope` is supplied; SD-JWT VC and the W3C formats remain selectable via an explicit query
- **Response Modes**: Supports `direct_post` and `direct_post.jwt`; DC API building blocks are not an end-to-end browser implementation
- **HAIP Mode**: Opt-in `profile: "haip"` enforcing HAIP 1.0 (DCQL, encrypted response, `x509_hash`, both `A128GCM`+`A256GCM`); out-of-profile choices are rejected
- **Response JWT Validation**: Encrypted `direct_post.jwt` / `dc_api.jwt` responses are ECDH-ES JWEs whose JSON payload is the Authorization Response (`vp_token` + `state`)
- **VP Token Validation**: per-format Presentation checks (Key Binding JWT for `dc+sd-jwt`, holder DID signature for `jwt_vc_json`, Data Integrity proof for `ldp_vc`, device authentication for `mso_mdoc`) covering signature, nonce, audience, expiry, and holder binding
- **ISO mdoc Online Profile**: `mso_mdoc` presentations with DCQL-keyed base64url CBOR `DeviceResponse`, verifier-reconstructed `OpenID4VPHandover` (redirect, Appendix B.2.6.1) or `OpenID4VPDCAPIHandover` (DC API, Appendix B.2.6.2), and ECDH-ES + A128GCM/A256GCM encrypted responses
- **W3C Digital Credentials API**: Handover/response-processing building blocks exist, but browser invocation is absent and the wallet harness rejects these modes
- **Credential Evidence**: Produces deterministic verifier diagnostics and reason codes
- **Verifier Attestation**: Verifier Attestation JWTs that carry their issuer's certificate chain in `x5c`, for the `verifier_attestation` Client Identifier Prefix
- **X.509 (`x509_san_dns` / `x509_hash`)**: PKIX chain validation with ephemeral auto-provisioning; `x509_hash` is the HAIP-mandated prefix
- **Durable Session State**: Optional persistence of request sessions and verification outcomes
- **Looking Glass Integration**: Live events for request generation, wallet submission, and policy decisions

## Service Deployment

The OID4VP implementation is mounted as plugin ID `oid4vp` in the backend protocol server.

- **Behind gateway** (recommended): `/oid4vp/*` exposed through the gateway
- **Standalone backend**: access verifier endpoints directly on the backend service
- **VC image deployment**: included in `protocolsoup-vc` image for VC-focused environments

## File Structure

| File | Purpose |
|------|---------|
| `plugin.go` | Plugin lifecycle, route registration, request session persistence, flow definitions |
| `handlers.go` | Request creation/retrieval, wallet response processing, verifier policy evaluation |
| `haip.go` | HAIP profile enforcement, W3C Digital Credentials API response modes, origin handling/audience |
| `mdoc_online.go` | ISO `mso_mdoc` OID4VP online profile: handover reconstruction (redirect + DC API), ECDH-ES + A128GCM/A256GCM JWE encrypt/decrypt |
| `mdoc_presentation.go` | mdoc `DeviceResponse` decoding and verification against the reconstructed `SessionTranscript` and IACA trust anchor |
| `issuer_trust.go` | Issuer trust for presented credentials: SD-JWT VC `x5c` trust anchors, the trusted issuer key set for W3C formats, and OAuth Token Status List fetch/validation |
| `verifier_identity.go` | Verifier identity signers for `verifier_attestation`, `x509_san_dns`, and `x509_hash` prefixes, including ephemeral certificate auto-provisioning |
| `contracts.go` | OID4VP contract checks (`dcql_query` xor scope, DCQL Credential Query members, response mode constraints, type headers) |
| `plugin_test.go` | OID4VP behavior, security, and regression tests |

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/oid4vp/request/create` | Create an OID4VP Authorization Request: a signed request object, or `authorization_request_parameters` for an unsigned `redirect_uri` request |
| GET | `/oid4vp/request/{requestID}` | Retrieve a signed request object by URI |
| POST | `/oid4vp/request/{requestID}` | Retrieve request object via POST transport |
| GET | `/oid4vp/request-signer-ca.cer` | Trust anchor of the request-signing chain, one DER certificate (`application/pkix-cert`), for wallets not deployed beside this verifier |
| POST | `/oid4vp/response` | Wallet submission endpoint (`direct_post` / `direct_post.jwt` correlated by `state`; `dc_api.jwt` correlated by `request_id`). Takes a `vp_token` or an Authorization Error Response (`error`, `error_description`, `error_uri`) |
| POST | `/oid4vp/result` | Read verification status/result (`pending`, `awaiting_redirect`, `completed` or `authorization_error`) with the `transaction_id` from request creation and, once a `redirect_uri` was returned, its `response_code`. A result is released once |

## Supported Flows

| Flow ID | Name | Description |
|---------|------|-------------|
| `oid4vp-direct-post` | DCQL + `direct_post` | Wallet posts `vp_token` and `state` directly to verifier response endpoint |
| `oid4vp-direct-post-jwt` | DCQL + `direct_post.jwt` | Wallet submits ECDH-ES `response` JWE containing JSON `vp_token` and `state` |

## Request and Response Contracts

### Authorization Request Rules

- `client_id` must use a Client Identifier Prefix this profile supports
- Exactly one of `dcql_query` or `scope` must be provided
- A `scope` value must be one of the values below, each an alias for a DCQL query (OID4VP 1.0 Section 5.5: "Such a scope parameter value MUST be an alias for a well-defined DCQL query"). Any other value is refused with `invalid_scope`. The request object carries `scope` and no `dcql_query`; the response is checked against the aliased query, so `vp_token` is keyed by its Credential Query `id`. Several values, space-delimited, ask for the credential of each. The Looking Glass event for the created request shows the aliased query as `scope_dcql_query`

| `scope` value | Credential Query `id` | Format | Asks for |
|---|---|---|---|
| `com.protocolsoup.mobile_driving_licence_presentation` | `mobile_driving_licence` | `mso_mdoc` | doctype `org.iso.18013.5.1.mDL`, claims `family_name` and `document_number` |
| `com.protocolsoup.university_degree_sd_jwt_presentation` | `university_degree_sd_jwt` | `dc+sd-jwt` | vct `https://protocolsoup.com/credentials/university_degree`, claims `degree` and `graduation_year` |
| `com.protocolsoup.university_degree_jwt_vc_json_presentation` | `university_degree_jwt_vc_json` | `jwt_vc_json` | type `https://protocolsoup.com/oid4vci/contexts/university-degree/v1#UniversityDegreeCredential` |
| `com.protocolsoup.university_degree_ldp_vc_presentation` | `university_degree_ldp_vc` | `ldp_vc` | type `https://protocolsoup.com/oid4vci/contexts/university-degree/v1#UniversityDegreeCredential` |

- Each DCQL Credential Query needs an `id` of alphanumeric, `_` or `-` characters that is unique in the request, a `format` this verifier verifies (`dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`, `ldp_vc`) and a `meta` object (OID4VP 1.0 Sections 6 and 6.1); a request whose query lacks one is refused with `invalid_request`
- For `direct_post` modes:
  - `response_uri` is required
  - `redirect_uri` must not be present
- For `dc_api` modes (W3C Digital Credentials API):
  - `origin` (Verifier Web Origin) is used; `response_uri` and `state` are not
  - `expected_origins` is included for signed requests
- In HAIP mode (`profile: "haip"`): DCQL is required, the response mode must be encrypted (`direct_post.jwt`/`dc_api.jwt`), and the signed-request Client Identifier Prefix must be `x509_hash`; out-of-profile choices are rejected with `invalid_request`
- Request JWT header `typ` must be `oauth-authz-req+jwt`
- A `redirect_uri` request is not signed (OID4VP 1.0 Section 5.9.3): the create response carries `authorization_request_parameters` and no `request` or `request_uri`, and `request_uri_method` must be absent (Section 5.1)

### Wallet Response Rules

- Redirect response modes require exact `state` correlation with an active request session
- `vp_token` is required for `direct_post`
- `response` (JWE) is required for `direct_post.jwt` and `dc_api.jwt`
- `direct_post.jwt` payload must include `vp_token` and matching `state`
- `dc_api.jwt` payload carries `vp_token` (no `state`); the audience is the `origin:`-prefixed Verifier Origin
- An encrypted response is an unsigned, encrypted JWT (OID4VP 1.0 Section 8.3); the verifier decrypts it with the ephemeral ECDH-ES key of the request
- For every format, `vp_token` is the JSON object keyed by Credential Query `id`, each value a non-empty array of Presentations, more than one only when the query sets `multiple` (OID4VP 1.0 Section 8.1). A `dc+sd-jwt` Presentation is an SD-JWT+KB string, an `mso_mdoc` Presentation a base64url `DeviceResponse` string, a `jwt_vc_json` Presentation a JWT string and an `ldp_vc` Presentation a JSON object (Appendix B). A `vp_token` in any other shape, or keyed by an `id` the request does not have, is refused with `vp_token_invalid`. Each Presentation is verified as the format of the Credential Query it is keyed under, so one response can carry Presentations in several formats
- A W3C Presentation, and each credential in it, must use an `alg` (`jwt_vc_json`) or a proof `type` and `cryptosuite` (`ldp_vc`) that the `vp_formats_supported` of the request lists, and is otherwise refused with `vp_format_unsupported` (Appendix B.1.3.1.3, B.1.3.2.3)
- A W3C Credential Query needs `meta.type_values`, a non-empty array of string arrays of fully expanded types, and its claim paths match on the root of the credential, for example `["credentialSubject", "degree"]` (Appendix B.1.1, B.1.2)

## Verifier Policy Evaluation

The verifier computes policy outcome from real token and credential validation signals:

- Nonce validation (`nonce` claim equals session nonce)
- Audience validation (wallet presentation audience includes verifier client ID)
- Expiry validation (`exp` claim freshness)
- Holder-binding validation (subject and key thumbprint alignment)
- Presented credential validation: the issuer signature against the verifier's trust anchors and trusted issuer keys, then the requested claims

Failures are emitted with deterministic machine-readable reason codes (for example `nonce_mismatch`, `audience_mismatch`, `vp_token_signature_invalid`, `holder_binding_mismatch`, `vp_format_unsupported`) and surfaced in Looking Glass.

## Trust Model

### Supported Client Identifier Prefixes

- `redirect_uri` (unsigned requests; `client_id` = `redirect_uri:<response_uri>`)
- `verifier_attestation`
- `x509_san_dns`
- `x509_hash` (the default, and HAIP-mandated; `client_id` = `x509_hash:<base64url(SHA-256(leaf-cert-DER))>`)

#### `decentralized_identifier`

- Not in the supported set. OpenID4VP 1.0 Section 5.9.3 requires the request to be signed with a private key associated with the DID, and the verifier holds no DID key
- Request creation answers `invalid_client` when the prefix is selected with `client_id_prefix` or carried in `client_id` (`TestCreateAuthorizationRequestRefusesDecentralizedIdentifier`)

#### `redirect_uri`

- The request is not signed. OpenID4VP 1.0 Section 5.9.3: "Requests using the redirect_uri Client Identifier Prefix cannot be signed because there is no method for the Wallet to obtain a trusted key for verification."
- The create response carries the request as `authorization_request_parameters`, with `dcql_query` and `client_metadata` as JSON-serialized strings; the request endpoints answer `404 invalid_request_uri` for it
- All verifier metadata is passed in `client_metadata`
- `request_uri_method` is refused with `invalid_request` (`TestRedirectURIPrefixRefusesRequestURIMethod`)

#### `verifier_attestation`

- The verifier signs the request object with the key named in the `cnf` claim of a Verifier Attestation JWT, and carries that JWT in the `jwt` JOSE header
- The attestation carries its issuer's certificate chain in `x5c`, without the CA. The issuer publishes no metadata and no key set (OpenID4VP 1.0 Section 12 leaves key retrieval out of scope)
- A wallet validates the chain against the issuer's CA, served at `GET /oid4vp/verifier-attestation-ca.cer`, and checks that the leaf certificate names the host of `iss`
- The chain is generated at first start and kept under `{SHOWCASE_DATA_DIR}/oid4vp` (`verifier_attestation_issuer_chain.pem`); without a data dir it is new in every process

#### `x509_san_dns` (OpenID4VP Section 5.9)

- Request object carries an `x5c` JOSE header without the root trust anchor
- Wallet validates PKIX chain, verifies leaf SAN matches `client_id` DNS name, confirms `response_uri` host matches, and verifies JWT signature against leaf public key
- The Client Identifier Prefix is inferred from `client_id`; the removed draft `client_id_scheme` parameter is not emitted
- When `OID4VP_X509_SANDNS_CERT_CHAIN_PEM` and `OID4VP_X509_SANDNS_PRIVATE_KEY_PEM` are unset, an ephemeral ECDSA P-256 self-signed CA + leaf chain is auto-generated at startup with the leaf SAN bound to the host of `SHOWCASE_BASE_URL`. The chain is valid for one year and serves `x509_hash` too; a host that is an IP address gets an `x509_hash` signer only
- Set the PEM env vars in production for certificate continuity across restarts

## State Persistence

When durable data storage is enabled, each OID4VP request session is persisted to its own file:

- `vc/oid4vp_request_sessions/{request_id}.json`

The verifier reads these files once, at startup, and answers every request from memory. A request writes only its own session file, and a session's file is deleted when the session is evicted (from 10 minutes after its request object expires). This keeps verifier result retrieval working across process restarts at a cost that does not grow with the number of live sessions. The file holds the session's `transaction_id` and, once the Response Endpoint has issued one, its Response Code, so after a restart a result is still released only to the session that created the request. Session files are read, written and removed only inside that directory: a file name is the server-generated `request_id`, and a symbolic link that leads out of the directory is not followed, so the verifier refuses to start while one is there. A `vc/oid4vp_request_sessions.json` left by an earlier release is no longer read or written and can be deleted.

## Error Semantics

| Error | Typical Trigger |
|-------|-----------------|
| `invalid_request` | Missing/malformed request parameters or invalid state mapping |
| `invalid_client` | Unsupported or invalid Client Identifier Prefix, or a `client_id` that does not match it |
| `invalid_request_uri` | Unknown or expired request object, or a request that is not signed and so has none |
| `invalid_request_object` | Request object type/header contract failure |
| `server_error` | Internal failure (signing/persistence/decryption pipeline) |

Verifier policy denials are returned as successful transport responses with policy object details, rather than protocol-level request errors.

## Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `SHOWCASE_BASE_URL` | Base URL used for generated `request_uri` and verifier endpoints | `http://localhost:8080` |
| `SHOWCASE_DATA_DIR` | Durable state root for request and wallet credential persistence | (unset) |
| `OID4VP_VERIFIER_ATTESTATION_ISSUER` | `iss` of the Verifier Attestation JWTs; the issuer's leaf certificate names its host | `<SHOWCASE_BASE_URL>/oid4vp/verifier-attestation` |
| `OID4VP_VERIFIER_ATTESTATION_CLIENT_ID` | Verifier `client_id` for the `verifier_attestation` prefix | `verifier_attestation:<host>` |
| `OID4VP_X509_SANDNS_CLIENT_ID` | Verifier `client_id` for the `x509_san_dns` prefix | `x509_san_dns:<host>` |
| `OID4VP_X509_SANDNS_CERT_CHAIN_PEM` | PEM-encoded certificate chain for `x5c` JOSE header | Generated chain, persisted under `{SHOWCASE_DATA_DIR}/oid4vp` when that is set |
| `OID4VP_X509_SANDNS_PRIVATE_KEY_PEM` | PEM-encoded private key matching the leaf certificate | Ephemeral key |

## Development Notes

- The verifier shares no state with the OID4VCI issuer. A `dc+sd-jwt` credential is accepted when its `x5c` chains to `OID4VP_SD_JWT_TRUST_ANCHOR_PEM` or to the root the issuer of the same deployment persisted and the leaf certificate does not name an issuer other than `iss` (`internal/vc/issuer_certificate.go`); an `mso_mdoc` when its `x5chain` chains to an IACA root; a `jwt_vc_json` or `ldp_vc` credential when its issuer is the Credential Issuer of the same deployment and a key that issuer publishes verifies it. A `jwt_vc_json` Presentation is a VC Data Model 1.1 verifiable presentation in the JWT encoding (Section 6.3.1): the verifier retrieves the signing key from the holder DID in `iss`, never from the presentation, requires `typ`, if present, to be `JWT`, and accepts a credential only when its `credentialSubject.id` is that DID. For `jwt_vc_json` and `ldp_vc` the `vp_token` must be the JSON object keyed by Credential Query `id` (OID4VP 1.0 Section 8.1), each Presentation is checked against the query it is keyed under, and the credential's JSON-LD expanded types must satisfy `meta.type_values` (Appendix B.1.1). `jwt_vc_json-ld` is refused in a DCQL query: OID4VP 1.0 Appendix B defines no such Credential Format Identifier. A Data Integrity proof on a credential is checked only under those published keys, never under a key the credential leads to. The holder's proof on a presentation is checked under the verification method it names, retrieved with the Controlled Identifiers v1.0 Section 3.3 algorithm for the `authentication` relationship; a method that is revoked or expired is refused. A holder verification method that is a `did:web` or `https` URL is retrieved over HTTPS from public addresses only, with each redirect checked the same way and the response limited to 1 MiB; a `did:jwk` or `did:key` method needs no request (VC Data Integrity 1.0 Section 5.14). A `did:key` or a `Multikey` verification method may carry an Ed25519, P-256 or P-384 public key (Controlled Identifiers v1.0 Section 2.2.2). Data Integrity processing loads no JSON-LD context from the network. A credential or presentation may name only the contexts held as local copies of the published files (`https://www.w3.org/2018/credentials/v1`, `https://w3id.org/security/data-integrity/v2`, `https://w3id.org/security/multikey/v1`, `https://w3id.org/security/jwk/v1`, `https://w3id.org/security/suites/ed25519-2020/v1` and `https://protocolsoup.com/oid4vci/contexts/university-degree/v1`); any other context, including an inline one, is refused, and a term no context defines or a relative identifier is refused with `DATA_LOSS_DETECTION_ERROR` (VC Data Integrity 1.0 Sections 2.4, 2.4.1 and 2.4.3). Anything else is denied with `credential_signature_invalid` or `credential_issuer_untrusted`
- The verifier reads a W3C credential only when it has what VC Data Model 1.1 says a verifiable credential MUST have: the credentials v1 context first (Section 4.1), `credentialSubject` (4.4), an issuer (4.5) and an issuance date (4.6), with identifiers that are URIs (4.2). For `ldp_vc` those are the `issuer` and `issuanceDate` properties. In the JWT encoding they are `iss` and `nbf`, and `sub`, `jti` and `exp` have to be present and equal whenever the `vc` claim carries `credentialSubject.id`, `id` or `expirationDate` (Section 6.3.1: the registered claim names "MUST be used, instead of or in addition to, their respective standard verifiable credential counterparts"). A credential that breaks one of these is refused with the reason.
- Looking Glass includes request contract data and policy diagnostics from live processing
- The wallet harness at `wallet.protocolsoup.com` is intended as a companion for real wallet interaction automation and stepwise execution
- Looking Glass exposes the redirect flows only; `profile: "haip"` and `dc_api.jwt` currently require direct API use, and the wallet harness does not invoke the browser Digital Credentials API

## Specifications

- OpenID for Verifiable Presentations 1.0
- JOSE (JWT/JWS/JWE) profiles used for request and response transport
- DCQL request contract semantics used by verifier request generation
- RFC 5280 / PKIX (X.509 certificate chain validation for `x509_san_dns`)
- DID Core, with `did:web`, `did:jwk` and `did:key` (verification methods of W3C credentials and presentations)
