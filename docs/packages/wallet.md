# protocolsoup-wallet

## Service Summary

- **Image:** `ghcr.io/parlesec/protocolsoup-wallet`
- **Purpose:** OID4VP presentation harness and OID4VCI wallet reference client. Imports or bootstraps credentials from real issuers, then presents to verifiers (including Looking Glass demos and callback submission).
- **Topology role:** Companion service for `protocolsoup-vc` or federation VC endpoints; called by UI/external tooling, then relays to verifier callbacks.

## Runtime Contract

### Ports

- `8080/tcp` (commonly mapped to host `8081`): wallet harness API.

### Dependencies

- Requires a reachable VC target (`WALLET_TARGET_BASE_URL`) exposing OID4VCI and OID4VP endpoints.
- Target host and callback URI are strictly validated against configured base URL.

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `WALLET_LISTEN_ADDR` | No | `:8080` | Listen address |
| `WALLET_TARGET_BASE_URL` | Yes | `https://protocolsoup.com` | Trusted verifier/issuer base URL |
| `WALLET_DID_METHOD` | No | `key` | DID method of the wallet's holder DID: `key`, `jwk` or `web`. Each session's wallet derives its DID from its own key (for `web`, from the wallet's own origin and session); no request or setting can give it another identifier |
| `WALLET_SESSION_TTL` | No | `20m` | In-memory wallet material TTL |
| `WALLET_CLIENT_ADDRESS_HEADER` | No | `X-Forwarded-For` | Header the proxy in front of the wallet writes the client's address in (`Fly-Client-IP` on Fly); the wallet accepts 100 requests per minute from each client network on `/authorize`, `/submit` and `/api/*` |
| `WALLET_RATE_LIMIT_EXEMPT_NETWORKS` | No | `(empty)` | Addresses and CIDR prefixes of the deployment's own services that forward clients' requests to the wallet; their requests are not counted |
| `WALLET_STRICT_SESSION_ISOLATION` | No | `true` | Require request/session scoping key for wallet isolation |
| `WALLET_ALLOW_EXTERNAL_VERIFIERS` | No | `true` | Allow OID4VP `request_uri` and OID4VCI endpoint fetches outside the configured target/issuer origin. External destinations must be HTTPS; the wallet resolves DNS and refuses private, loopback, link-local, multicast, or shared-address destinations, including redirect hops. Failed `request_uri` fetches report HTTP status without reflecting upstream bodies. |
| `WALLET_ALLOWED_CORS_ORIGINS` | No | `https://protocolsoup.com,https://www.protocolsoup.com,https://protocolsoup.fly.dev` | CORS allow-list |
| `WALLET_HTTP_TIMEOUT` | No | `15s` | Upstream request timeout |
| `WALLET_DEVICE_KEY_PATH` | No | `(empty)` | Persistent `mso_mdoc` holder device key (EC P-256) file path; empty uses an ephemeral key |
| `WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM` | No | System roots only | Additional PEM CA roots trusted for `x509_san_dns` / `x509_hash` request objects; `x5c` certificates are never self-trusted |
| `WALLET_TRUSTED_VERIFIER_ATTESTATION_ISSUERS` | No | `(empty)` | Comma-separated `iss` values of the Verifier Attestation issuers trusted for `verifier_attestation` requests |
| `WALLET_VERIFIER_ATTESTATION_TRUST_ANCHOR_PEM` | No | `(empty)` | PEM CA certificates of those issuers; the only roots the `x5c` chain of a Verifier Attestation JWT is validated against |
| `WALLET_MDOC_IACA_ROOT_PEM` | Required for `mso_mdoc` and `dc+sd-jwt` storage | `(empty)` | PEM IACA root(s) trusted when verifying the `IssuerAuth` of an issued `mso_mdoc` and the `x5c` chain of an issued `dc+sd-jwt` before it is stored. Multiple certificates are additive. Include ProtocolSoup's issuer IACA (and any other independently obtained IACA roots this wallet should accept). |
| `WALLET_CLIENT_ATTESTATION_ATTESTER_JWK_JSON` | No | `(empty)` | Attester private JWK (+ `x5c`) used to mint `OAuth-Client-Attestation` JWTs. Together with the key-attestation attester JWK, enables the HAIP issuance path |
| `WALLET_CLIENT_ATTESTATION_KEY_ATTESTATION_JWK_JSON` | No | `(empty)` | Attester private JWK (+ `x5c`) used to mint Appendix D `key_attestation` JWTs for HAIP credential proofs |
| `WALLET_OID4VCI_ATTESTED_CLIENT_ID` | No | `protocolsoup-wallet` | Attested `client_id` / client attestation JWT `sub` / client attestation PoP JWT `iss` when HAIP attestation material is configured |
| `WALLET_CLIENT_ATTESTATION_ISSUER` | No | `https://wallet.protocolsoup.com/attester` | `iss` claim on client attestation JWTs |

### Storage And Volumes

- Session wallet key material and credential cache are in-memory per scope key, expiring based on `WALLET_SESSION_TTL`. Durable encrypted credential-at-rest storage (OID4VCI 1.0 §15.3 SHOULD; requirement CW-100) is deferred until the platform vault initiative — a temporary Fly-backed vault would be throwaway once storage moves to HashiCorp. Credentials, JWT holder keys, refresh tokens, and DPoP/client-instance state do not survive process restart. The mdoc device key at `WALLET_DEVICE_KEY_PATH` is the exception so DeviceAuth survives restarts. Do not advertise hardware or ISO 18045 assurance properties that software keys cannot prove; key-attestation `key_storage` / `user_authentication` claims stay env-gated and omitted by default.
- Automatic OID4VCI bootstrap omits `wallet_user_id`, allowing the issuer to select its designated default identity record. It selects a wallet signing key from the configuration's advertised JWT proof algorithms (ES256 when advertised, otherwise RS256/EdDSA) and signs every batch proof with a key of that same algorithm. Anonymous pre-authorized proof JWTs omit `iss`. The proof carries the public key in the JOSE `jwk` header, unless the Credential Configuration is bound to a DID (`cryptographic_binding_methods_supported` lists DID methods and neither `jwk` nor `cose_key`); then it names the key with a `kid` that is a `did:key` or `did:jwk` DID URL (OID4VCI 1.0 Appendix F.1). A failed credential notification after a successful issuance does not unwind the stored credential.
- `WALLET_MDOC_IACA_ROOT_PEM` must contain the public IACA root for the configured issuer. Hosts typically copy the issuer's persisted public `iaca_root.pem` into that wallet environment variable or secret before deploying the wallet.
- Hosted ProtocolSoup CI also copies the showcase verifier request-signer CA (`{SHOWCASE_DATA_DIR}/oid4vp/x509_request_signer_chain.pem`, last certificate) into `WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM` so Looking Glass `x509_hash` (the verifier's default) and `x509_san_dns` presentations can validate the live `x5c` chain. The default compose file does the same with its one-shot `verifier-trust-anchor` service. A wallet deployed elsewhere fetches the same certificate from the verifier at `GET /oid4vp/request-signer-ca.cer` (DER). Roots carried in `x5c` are never self-trusted.
- A `verifier_attestation` request is accepted when the `iss` of its Verifier Attestation JWT is in `WALLET_TRUSTED_VERIFIER_ATTESTATION_ISSUERS`, the JWT's `x5c` chain validates to a CA in `WALLET_VERIFIER_ATTESTATION_TRUST_ANCHOR_PEM`, and the leaf certificate names the host of `iss` (OpenID4VP 1.0 Section 5.9.3). The wallet makes no request to the issuer. It refuses an attestation whose `typ` is not `verifier-attestation+jwt`, whose `exp` passed or whose `nbf` comes more than 30 seconds from now, or whose `sub` is not the Client Identifier without its prefix, and a request whose `response_uri` is not a `redirect_uris` entry of the attestation or whose signature does not validate with the `cnf` key (Sections 5.9.3 and 12). Hosted ProtocolSoup CI copies the showcase verifier's attestation CA (`{SHOWCASE_DATA_DIR}/oid4vp/verifier_attestation_issuer_chain.pem`, last certificate) into that secret; a wallet deployed elsewhere fetches it from `GET /oid4vp/verifier-attestation-ca.cer` (DER).
- When `WALLET_DEVICE_KEY_PATH` is set, the `mso_mdoc` (ISO/IEC 18013-5) holder device key is persisted to that file so the device binding of issued mdoc credentials survives restarts; mount a durable volume for it. `fly.wallet.toml` uses `/data/device-key.pem` on the `protocolsoup_wallet_data` volume. Otherwise the device key is ephemeral.
- The wallet stores an issued `mso_mdoc` only after its document-signer chain,
  Annex B profile, signature, tagged MSO, digests, validity interval, document
  type, and namespaces verify against `WALLET_MDOC_IACA_ROOT_PEM`, and only when
  `deviceKeyInfo.deviceKey` is a key the wallet holds: the wallet device key, or
  the proof key of a batch instance. DeviceResponse is signed with that key.
  CRL/OCSP revocation remains an external trust-policy responsibility.
- External issuer offer, metadata, token, nonce, credential, JWKS, notification,
  and OID4VP `request_uri` endpoints pass through the wallet URL policy. Userinfo,
  non-HTTPS public origins, and destinations whose hostname or DNS-resolved
  address is private, loopback, link-local, multicast, shared (`100.64.0.0/10`),
  or otherwise non-global unicast are rejected. Redirect hops are re-checked
  against the same policy, and the outbound client dials only an address that
  passed that check. Failed `request_uri` fetches return the HTTP status without
  reflecting upstream response bodies. The configured ProtocolSoup issuer and
  target origins remain trusted for local deployments.

### Health And Readiness

- `GET /health` returns service status and the deployed commit when
  `BUILD_COMMIT` is configured.
- Readiness depends on VC target reachability when `/submit` is used.

## OID4VCI Client (Reference Implementation)

The wallet runs a unified, metadata-driven OID4VCI client shared by automatic bootstrap (`POST /api/issue`, `/submit` bootstrap) and external import (`POST /api/import`):

- **Grants:** `pre-authorized_code` (with optional `tx_code`) and `authorization_code`.
- **Authorization code:** discovers RFC 8414 AS metadata; sends PKCE `S256` in every authorization request and refuses an AS whose `code_challenge_methods_supported` omits `S256` (RFC 7636 §4.2); uses PAR when the AS requires or advertises it (and HAIP attestation material is configured for the HAIP path); completes at `GET /api/oid4vci/callback`. After PAR, the browser authorization redirect carries only `client_id` and `request_uri` (FAPI2 SP Final §5.3.3.2). PAR and token use the same client attestation authentication. The wallet UI keeps the offer in the current tab and opens the AS authorize step in a popup (same-tab fallback if popups are blocked, with `sessionStorage` restoring offer context on return). Resource-endpoint DPoP nonce challenges are accepted as HTTP 401 or 400. The same HAIP client can authorize for a protected resource (paste discovery URL + resource URL + scope into Import → `POST /api/import` with `discovery_url`, `resource_endpoint`, `scope`): after token exchange the callback GETs the resource with DPoP and `x-fapi-interaction-id` instead of redeeming a credential — this is ordinary OAuth resource access. When a pasted discovery URL is `openid-configuration` or `oauth-authorization-server`, the wallet checks that metadata `issuer` matches the Issuer URL derived from that discovery URL (OIDC Discovery §4.3 / RFC 8414 §3.3) and **stops** on mismatch — it must not continue to PAR or try another well-known path. FAPI2 OIDC discovery uses `{issuer}/.well-known/openid-configuration`; `{issuer}/.well-known/oauth-authorization-server` (OIDC append placement) is rewritten to `openid-configuration`. RFC 8414 insertion (`/.well-known/oauth-authorization-server/{path}`) is unchanged for HAIP. When a paste contains both well-known URLs, `openid-configuration` wins.
- **Wallet-initiated issuance:** paste a Credential Issuer identifier (or `/.well-known/openid-credential-issuer` metadata URL) into Import. `POST /api/import` with `credential_issuer` fetches Credential Issuer Metadata and returns `configuration_selection_required` plus `credential_configurations` from `credential_configurations_supported`. After the holder picks a configuration, a second import with `credential_configuration_id` starts `authorization_code` (empty grant — no issuer_state). Authorization Server discovery URLs are rejected as credential issuers.
- **UI protocol mode:** the SPA classifies input and deep links as credential issuer, offer, issued credential, protected resource, presentation request, or AS discovery, then reshapes tabs and CTAs (`Issue` + Discover/Import vs `Request` + Resolve/Review/Present). Before PAR it shows issuer identifier, selected format/`vct`, and requirements taken from real metadata (PAR, DPoP, client attestation, encryption, holder binding). After Discover, the configuration picker stays on Issue so a later **Request again** can start a new PAR without rediscovering (`request_uri` is single-use). Used Issue steps collapse; **Request again** and **Continue to Issuer** remain on the collapsed headers. Reset mode returns to idle.
- **HAIP path (env-gated):** when both attestation attester JWKs are configured, the client can present client attestation + PoP, DPoP-bound tokens, and Appendix D key attestation on proofs for HAIP configurations / AS metadata that require them. When AS metadata advertises `challenge_endpoint` (OAuth 2.0 Attestation-Based Client Authentication §6.1), the wallet POSTs for an `attestation_challenge` and includes it as the Client Attestation PoP JWT `challenge` claim. On a DPoP `use_dpop_nonce` challenge (PAR or token), the wallet retries with a fresh DPoP proof **and** a new client attestation PoP `jti` (Client Attestation JWT may be reused), refreshing the attestation challenge from `OAuth-Client-Attestation-Challenge` or the challenge endpoint when advertised.
- **Credential request:** when Credential Issuer Metadata advertises `batch_credential_issuance`, the wallet sends 5 pairwise-distinct JWT proofs in `proofs.jwt`, or `batch_size` of them when that is smaller. Every proof of a batch is by a new key that the wallet uses for nothing else, because OpenID4VP 1.0 Section 15.5 names "the public key a Credential is bound to" as a way to link presentations; a request with one proof is by the wallet's own key (the persistent device key for `mso_mdoc`). For HAIP configurations, those keys are listed in a single Key Attestation JWT (`attested_keys`) and each proof carries that same JWT in its `key_attestation` header (HAIP 1.0 Section 4.5.1; OID4VCI 1.0 Appendix F.1). A proof that carries a Key Attestation names its key the same way as one that does not: with `jwk`, or with a `kid` that is a DID URL when the Credential Configuration binds the Credential to a DID. The Key Attestation carries `iat`, the `c_nonce` in `nonce`, and an `exp` 24 hours later (OID4VCI 1.0 Appendix D.1: "MUST be present if the attestation is used with the JWT proof type"). `exp` is the "time at which the key attestation and the key(s) it is attesting expire", so the wallet signs no proof and no presentation with a key after the `exp` of the latest Key Attestation it sent for it; a Credential bound to such a key has to be issued again. Returned `credentials` are matched to those keys by the key each one names (`cnf`, mdoc `deviceKeyInfo.deviceKey`, or for a W3C credential the `did:jwk` or `did:key` in `credentialSubject.id`), not by response array order. The wallet keeps every proof key a Credential comes back bound to, stores each instance with it, and signs a presentation of an instance with that instance's key (OID4VCI 1.0 Section 8.3: "Each key provided by the Wallet is used to bind to, at most, one Credential"). A response that holds a Credential bound to a key the wallet sent no proof for, or two Credentials bound to one key, is refused and nothing of it is kept (Section 11.1). The instance bound to the first proof's key becomes the active credential. In `/api/session` each credential lists its `holder_key_thumbprint`, and the instances of one response share a `batch_id`. Refreshing a Credential removes the other instances of its batch and their keys.
- **Single use:** the wallet presents each instance of a batch once. OpenID4VP 1.0 Section 15.5: "a Wallet can use an issued Credential instance only once in a Presentation to a specific Verifier, before discarding the Credential, thus avoiding linking on the above basis ever occurring". Once the Authorization Response has been sent, also when the exchange fails in transit, the wallet deletes the presented instance and its key, and another instance of the batch becomes active. When the last instance is gone and the wallet holds a Refresh Token for the batch, it requests a new batch at once (`grant_type=refresh_token`, then a Credential Request; OID4VCI 1.0 Section 14.5), and those hops are in the same `_protocol_exchanges`. Without a Refresh Token the Credential has to be issued again (OID4VCI 1.0 Section 14.5): the wallet's automatic bootstrap obtains a new batch from its own issuer on the next request that needs one, and a Credential imported from an offer has to be imported again. A Credential whose Credential Response held no other is the wallet's only instance, so it is kept and presented again, and its presentations can be linked by its Issuer signature and key. `/api/present` and `/submit` report what became of the presented instance in `credential_instance` (`single_use`, `discarded`, `unused_instances_remaining`, `top_up`) and in the Looking Glass events `Credential Instance Discarded`, `Credential Instance Kept`, `Credential Instances Topped Up`, `Credential Instance Top-Up Failed`, and `No Unused Credential Instance Remains`.
- **Credential request/response encryption:** the wallet encrypts Credential and Deferred Credential Requests as compact JWE (`application/jwt`, ECDH-ES + A128GCM/A256GCM) when metadata sets `credential_request_encryption.encryption_required` to true, or when the request includes `credential_response_encryption` (OID4VCI 1.0 §8.2 / §9). Advertising request-encryption JWKs with `encryption_required` false is a MAY; this wallet leaves those requests as JSON so deferred polling stays `application/json` unless encryption is required.
- **Deferred polling:** follows `transaction_id` via the advertised `deferred_credential_endpoint`. Credential and deferred endpoints may return HTTP 202 (with optional `interval`); both endpoints retry DPoP `use_dpop_nonce` challenges (HTTP 401/400) the same way as other HAIP resource calls.
- **Notifications:** reports `credential_accepted` to the advertised `notification_endpoint` with the access-token-bound `notification_id`. Notification is a DPoP-bound resource call (RFC 9449): the wallet retries HTTP 401/400 `use_dpop_nonce` and sends `x-fapi-interaction-id`. Success is HTTP 2xx (typically 204). A failed notification after a successful issuance does not unwind the stored credential.
- **`credential_identifiers`:** when the token response returns them, credential requests use `credential_identifier` and omit `credential_configuration_id`.
- **Issuer metadata trust:** fail-closed — fetched Credential Issuer Metadata must present a `credential_issuer` that matches the offer's issuer identifier.
- **Holder binding:** JWT `sub` is optional on SD-JWT VC. The wallet stores an issued JWT/SD-JWT when RFC 7800 `cnf` is present (HAIP requires `cnf.jwk` when cryptographic holder binding is used) or when `sub` / `credentialSubject.id` is present. It does not reject a HAIP `dc+sd-jwt` solely for a missing `sub`.
- The wallet reads a W3C credential only when it has what VC Data Model 1.1 says a verifiable credential MUST have: the credentials v1 context first (Section 4.1), `credentialSubject` (4.4), an issuer (4.5) and an issuance date (4.6), with identifiers that are URIs (4.2). For `ldp_vc` those are the `issuer` and `issuanceDate` properties. In the JWT encoding they are `iss` and `nbf`, and `sub`, `jti` and `exp` have to be present and equal whenever the `vc` claim carries `credentialSubject.id`, `id` or `expirationDate` (Section 6.3.1: the registered claim names "MUST be used, instead of or in addition to, their respective standard verifiable credential counterparts"). A credential that breaks one of these is refused with the reason.
- **Issuer key resolution:** the wallet stores a credential only after its issuer signature verifies, whichever issuer returned it, its own configured issuer included. JWT and SD-JWT issuer signatures are verified against `jwks_uri` advertised in Credential Issuer Metadata and RFC 8414 Authorization Server metadata. The ProtocolSoup OID4VCI Authorization Server advertises `jwks_uri` as `{issuer}/.well-known/jwks.json`. The wallet stops at the first non-empty JWK set and does not probe SD-JWT VC Issuer Metadata (`/.well-known/jwt-vc-issuer`) — that resource is not a JWK Set. Speculative ProtocolSoup JWKS paths (`/.well-known/jwks.json`, `/api/.well-known/jwks.json`, `/oidc/.well-known/jwks.json`) run only when no advertised `jwks_uri` yielded keys. An SD-JWT VC that none of those keys verifies is verified through its `x5c` chain, which must reach a root in `WALLET_MDOC_IACA_ROOT_PEM` (HAIP 1.0 Section 6.1.1). Its leaf certificate must not name an issuer other than `iss`; a leaf that names none is accepted only in a Credential Response from the Credential Issuer that `iss` identifies.
- **Metadata discovery:** Credential Issuer Metadata uses OID4VCI §12.2.2 well-known insertion and preserves a trailing slash on the issuer path; OAuth Authorization Server metadata follows RFC 8414 §3.1 (`oauth-authorization-server` only — no `openid-configuration` fallback) and strips it. Concurrent GETs to the same discovery URL are single-flighted so overlapping imports cannot race issuer discovery. Identifiers are compared exactly, with no normalization: metadata `credential_issuer` against the offer (OID4VCI §12.2.4), Authorization Server `issuer` (RFC 8414 §3.3) and the RFC 9207 `iss` response parameter. The callback checks `iss` before it reads `code` or `error` (RFC 9207 §2.4): a response without `iss` is refused when the Authorization Server's metadata sets `authorization_response_iss_parameter_supported` and always on the HAIP path, and a response that carries `iss` is discarded when the metadata does not set it. A Credential Offer's `authorization_server` hint must name one of the metadata's `authorization_servers` or the import stops (OID4VCI §4.1.1); it narrows the choice only when several are listed.
- **Key attestation levels:** the wallet's key attestations assert no `key_storage` or `user_authentication`. OpenID4VCI 1.0 Appendix D.2 defines each value as an assertion that key storage or user authentication resists an ISO/IEC 18045 attack potential, and this software wallet's keys have had no such vulnerability analysis, so it backs no level and no setting makes it claim one. When a configuration's `key_attestations_required` names `key_storage` or `user_authentication` values, the wallet stops before the Token Request with a 400 that names them.
- **Authorization details:** when the Credential Issuer metadata has `authorization_servers`, the wallet's `authorization_details` name the Credential Issuer in `locations`, in both the pushed and the direct authorization request (OID4VCI §5.1.1).
- **Credential refresh:** when a Token Response carries a `refresh_token`, the wallet keeps it with the Credential (for a batch, with the batch, so it outlives the instances the wallet discards), with the issuer and Authorization Server metadata and the original client authentication (on the HAIP path, the same client attestation and DPoP key). `POST /api/refresh` redeems it (`grant_type=refresh_token`, RFC 6749 §6), requests the Credential again without the End-User, replaces the old Credential and the other instances of its batch, and keeps a rotated `refresh_token` (OID4VCI §14.5). The wallet runs the same refresh on its own when it has presented the last instance of a batch.

Looking Glass OID4VCI pre-authorized executors create the issuer offer, then
delegate redemption to this wallet via `POST /api/import` (with
`looking_glass_session_id`) so token, proof, credential, and deferred polling
run in the harness — not in the browser. The issuer-initiated Looking Glass
flow creates and optionally delivers an `authorization_code` offer, then
observes issuer-side milestones via `status_uri`; it does not redeem codes
in-browser. The issuer records this wallet's pushed authorization, Token and
Credential Requests for that offer in the Looking Glass session the offer was
created from, so its creator sees them in full, including the Client
Attestation, the tokens and the issued credential. Pointing Looking Glass **Advanced** `credential_offer_endpoint` at this wallet
(and configuring HAIP attestation env when required) is how an end-to-end
wallet-driven authorization-code / HAIP issuance path is exercised.

## API Surface

- `GET /health`
- `GET /authorize`
  - Public OID4VP authorization endpoint. A signed request arrives as `client_id`, `request_uri` and optionally `request_uri_method`; an unsigned `redirect_uri` request arrives as its Authorization Request parameters (OID4VP 1.0 Section 5.9.3)
  - Redirects into the wallet SPA consent flow (does not auto-present)
  - SPA resolve auto-issues the request-inferred credential profile when the
    current wallet store has no DCQL match (for example after switching from
    an mdoc plan to an SD-JWT plan)
  - Result UI treats `response_uri` 2xx replies (`redirect_uri` or empty
    body) as accepted; Looking Glass `result.policy.allowed` remains the denial
    signal for ProtocolSoup verifiers.
  - The wallet redirects the user agent to every verifier `redirect_uri` (OID4VP 1.0
    Section 8.2, HAIP 1.0 Section 5.1; requirements VP-031 and CW-H020). `/api/present`
    and `/submit` return the URI as `redirect_uri`, as received, with
    `wallet_redirect_path`. The wallet page navigates to that path.
  - A `redirect_uri` that is not an absolute URI (RFC 3986 Section 4.3) has no
    redirect: the response gives the reason as `redirect_uri_not_followed`. Both
    outcomes are a `verifier_redirect` Looking Glass event.
- `GET /api/redirect/{handle}`
  - Answers `303 See Other` with the held `redirect_uri` in `Location`, whatever its
    scheme, and no body. The user agent decides what it opens.
  - A handle is answered once, then `404`. A wallet session holds the redirect of its
    latest presentation or decline only, until it is requested or the session expires.
- `POST /api/decline`
  - Returns an Authorization Error Response to the verifier (OID4VP 1.0 Section 8.5).
    It is the only route that does: Section 15.1 has a wallet obtain its End-User's
    consent before it returns an error.
  - Takes the request as `/api/present` does. Sends `error=access_denied` and `state`,
    with no `error_description` (Section 15.9), for a request the wallet could present
    to. Sends the request's own error (`invalid_request`, `invalid_scope`,
    `invalid_transaction_data`, `unsupported_response_type`) with a fixed
    `error_description` for a request the wallet refused.
  - Posts to `response_uri` as `application/x-www-form-urlencoded`. For
    `direct_post.jwt` the parameters are encrypted to the key in `client_metadata.jwks`
    and sent as `response`; with no key they are sent as form parameters
    (Section 8.3.1).
  - Returns `mode: "decline"` and `authorization_error_response`: `sent`, `error`,
    `error_description`, `wallet_reason`, `state`, `response_uri`, `response_mode`,
    `encrypted`, `not_encrypted`, `upstream_status` and `upstream_body`. A
    `redirect_uri` in the verifier's answer is returned and followed as after a
    presentation.
  - Sends nothing, and reports why in `not_sent`, for a request it has not tied to a
    verifier: a Request Object whose signature it could not validate, or a
    `response_uri` the Client Identifier does not name.
  - Looking Glass events: `Authorization Error Response Sent`, `Held` or `Not Sent`.
- `POST /submit`
  - Supports `mode=one_click` (default)
  - Supports `mode=stepwise` with steps: `bootstrap`, `issue_credential`, `build_presentation`, `submit_response`
  - Takes the request as `request` (the request object) or as `openid4vp_uri` (an unsigned Authorization Request, `openid4vp://authorize?...`)
  - For `direct_post.jwt`, encrypts the Authorization Response to the verifier's ephemeral ECDH-ES key from `client_metadata.jwks` (OID4VP 1.0 Section 8.3); the HTTP form contains only `response`
- `POST /api/resolve`, `POST /api/present`, `POST /api/preview`, `GET /api/session`
- An unsigned request is one under the `redirect_uri` Client Identifier Prefix (OID4VP 1.0 Section 5.9.3). The wallet reads it from the Authorization Request parameters, with `dcql_query` and `client_metadata` as JSON-serialized strings, sends its response to the URI the `client_id` names, and refuses a `response_uri` that names another. `/api/resolve` returns the request as `openid4vp_uri`, and `/api/preview`, `/api/present` and `/submit` take it back in that member. A request that carries `request_uri_method` without a `request_uri` is refused (Section 5.1).
- A request object the wallet cannot verify with a key the Client Identifier Prefix associates with the verifier is refused with 400 `invalid_request_object` (RFC 9101 Section 6.2). That includes every request object under `redirect_uri:`. An unsigned request under a prefix that requires a signature is refused with `invalid_request`. The wallet registers no verifiers, so a `client_id` that carries no prefix it supports is refused as well.
- A session has one wallet. Responses report its holder DID as `wallet_subject`, which the wallet derives from its own key by `WALLET_DID_METHOD`. Requests cannot set it: `wallet_subject` is no longer a request field, and the `/api/*` endpoints, which refuse unknown fields, answer 400 `invalid_request` to a body that still sends it. `WALLET_DEFAULT_SUBJECT`, the placeholder `did:example` value sessions used to start from, no longer exists.
- A request the wallet refuses after it knows the `response_uri` and Client Identifier is answered 400 with `authorization_error_response`: the error the wallet holds for the verifier, with `"sent": false` and `"awaiting_end_user": true`. `/api/resolve`, `/api/preview`, `/api/present` and `/submit` send the verifier nothing for it; `POST /api/decline` returns it. That covers a `redirect_uri` beside `response_uri` (Section 8.2), `transaction_data` (Section 8.4), a `direct_post.jwt` request with no key in `client_metadata.jwks` (Section 8.3), an unknown `scope`, and a missing `nonce` or `response_type`. A request to present that no stored Credential satisfies is answered 400 `access_denied` the same way.
- `/api/resolve`, `/api/preview`, `/api/present`, `/api/decline`, and `/submit` return `_protocol_exchanges`, on error responses as well as successes: every HTTP hop the wallet made for the call, such as the request object retrieval, DID and verifier attestation issuer lookups, any issuance the call ran, and the Authorization Response or Authorization Error Response to `response_uri`. A body larger than 1 MiB is not recorded, and the hop's `extra` says so. When the wallet sends a Credential Request as a JWE, or receives an encrypted Credential Response, the hop keeps the JWE as its body and adds `request_plaintext` or `response_plaintext`: the exact bytes the wallet encrypted or decrypted. The Authorization Response of a `direct_post.jwt` request is recorded the same way: the body is the form whose `response` is the JWE, and `request_plaintext` is the JSON the wallet encrypted, with the `vp_token` object in it.
- A request made with `scope` in place of `dcql_query` is answered as the DCQL query the value is an alias for (OpenID4VP 1.0 Section 5.5), with `vp_token` keyed by that query's Credential Query ids. The wallet knows the four scope values the ProtocolSoup verifier defines (`com.protocolsoup.mobile_driving_licence_presentation`, `com.protocolsoup.university_degree_sd_jwt_presentation`, `com.protocolsoup.university_degree_jwt_vc_json_presentation`, `com.protocolsoup.university_degree_ldp_vc_presentation`) and answers any other with a 400 whose `error` is `invalid_scope`.
- When several stored credentials satisfy a request, the wallet presents the one that is active and only changes it when the request names another configuration or format, or a `credential_id`. A request that names none of them is answered with a stored Credential that satisfies its query, whatever configuration it is of; only when it holds no Credential that does, the wallet obtains one from its own issuer. It reads the issuer's `credential_configurations_supported` and asks for a configuration in the requested format whose `vct` is one of the Credential Query's `vct_values`, or whose `doctype` is its `doctype_value`; among those, a wallet with attestation material takes one that requires a key attestation and a wallet without it takes one that does not. A configuration the request names is asked for as named. The instances of a batch are presented one after another, each once and each signed with its own key.
- The wallet presents only Credentials it obtained through OID4VCI. `credential_jwt` is a member of its responses; no request can hand it a Credential. The `/api/*` endpoints answer 400 `invalid_request` to a body that sends `credential_jwt`, and `/submit` does not read it. A request picks among the Credentials the session holds with `credential_id`.
- `POST /api/issue` — OID4VCI bootstrap against the configured issuer
- `POST /api/refresh` — refresh a held Credential with its Refresh Token (`credential_id` optional, default the active one); answers 400 when the wallet holds no Refresh Token for it
- `POST /api/import` — import from an external credential offer (pre-authorized or authorization_code), start wallet-initiated issuance from `credential_issuer` (optional `credential_configuration_id`), or HAIP authorize + DPoP GET of a protected resource (`discovery_url`, `resource_endpoint`, `scope`, optional `wallet_base_url`)
- `GET /api/oid4vci/callback` — authorization-code redirect callback. A browser is redirected on to the wallet app with `oid4vci_status` and `oid4vci_message`; a user agent whose `Accept` names `application/json` and not `text/html` is answered in place with the stored credential (`credential_id`, `credential_jwt`, `credentials`, ...) or `error`/`error_description`, plus `_protocol_exchanges` for the Token and Credential Requests that redeemed the code
- `GET /llms.txt`, `GET /llms-full.txt`, `GET /.well-known/api-catalog`, `GET /.well-known/agent-skills/use-wallet-harness/SKILL.md` — agent discovery (not protocol endpoints). Indexed from [docs.protocolsoup.com/llms.txt](https://docs.protocolsoup.com/llms.txt) and the repository README. Headless interface is the HTTP JSON API above; QR/deeplinks are human handoffs. Not an MCP server.

## Quick Start

### docker run

```bash
docker run -p 8081:8080 \
  -e WALLET_TARGET_BASE_URL=http://host.docker.internal:8080 \
  -e WALLET_ALLOWED_CORS_ORIGINS=http://localhost:3000 \
  ghcr.io/parlesec/protocolsoup-wallet:latest
```

### docker compose snippet

```yaml
services:
  wallet:
    image: ghcr.io/parlesec/protocolsoup-wallet:latest
    ports:
      - "8081:8080"
    environment:
      - WALLET_TARGET_BASE_URL=http://vc-service:8080
      - WALLET_ALLOWED_CORS_ORIGINS=http://localhost:3000
```

## Security Hardening

- Keep `WALLET_STRICT_SESSION_ISOLATION=true` outside debug scenarios.
- Set a narrow `WALLET_ALLOWED_CORS_ORIGINS` list.
- Leave `WALLET_ALLOW_EXTERNAL_VERIFIERS=true` only when this wallet should fetch third-party `request_uri` / issuer endpoints; the URL policy still refuses non-public destinations. Advisory [GHSA-q7jr-2q6f-gw44](https://github.com/ParleSec/ProtocolSoup/security/advisories/GHSA-q7jr-2q6f-gw44) covers pre-patch `request_uri` SSRF (`v2.0.0`–`v4.1.0`).
- Place wallet and VC services on private networks; expose only required ingress.
- Rotate and monitor upstream credentials and trust boundaries at the VC target.

## Troubleshooting

- **`session isolation key is required`:** supply `looking_glass_session_id` or `request_id` in `/submit`.
- **`wallet_submission_failed`:** `/submit` returns `422 Unprocessable Content` with the issuer or credential-selection error; choose a credential format compatible with the request, or name a Credential the session holds with `credential_id`.
- **`mso_mdoc credential is not bound to this wallet's device key or to a proof key it kept`**, or **`the Credential is bound to a key ... which this wallet holds no private key for`:** a Credential can be presented only by the wallet session that holds the key it is bound to. A batch instance is bound to a key of the session that requested it, and that key is deleted once the instance has been presented.
- **`response_uri ... does not match trusted verifier callback`:** request object callback does not match `WALLET_TARGET_BASE_URL`.
- **`wallet does not have a credential that satisfies the presentation request`:** ensure the selected OID4VCI credential format issues a credential requested by the OID4VP DCQL query.
- **`credential configuration ... requires haip attestation material`:** this is the HAIP *issuance* gate on `POST /api/import` and OID4VP `/submit` auto-issue (HTTP 400). The hosted wallet is configured with `WALLET_CLIENT_ATTESTATION_ATTESTER_JWK_JSON` and `WALLET_CLIENT_ATTESTATION_KEY_ATTESTATION_JWK_JSON` (with `x5c`). A self-hosted wallet without those JWKs must set them or choose a non-HAIP configuration. A named configuration is asked for as named: a request for `MobileDrivingLicenceMsoMdocHAIP` or `UniversityDegreeCredentialSDJWTHAIP` is not answered from a general configuration, and a request for a general configuration is not answered from one that requires a key attestation.
- **Upstream timeout/failure:** check `WALLET_HTTP_TIMEOUT` and VC target health.

## Versioning And Tags

- `latest` is published from default-branch builds.
- `sha-*` tags are emitted per build for immutable traceability.
- release tags publish semver variants (`vX.Y.Z`, `vX.Y`, `vX`).

## Related Docs

- Package index: [README.md](README.md)
- VC service docs: [vc.md](vc.md)
- Federation service docs: [federation.md](federation.md)
