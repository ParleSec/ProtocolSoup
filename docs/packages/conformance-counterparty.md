# `protocolsoup-counterparty`

> Not a ProtocolSoup deployment component. Self-hosters do not need it, and no product UI links to it.

## Service Summary

- **Image:** none published. CI builds `docker/Dockerfile.conformance-counterparty` and deploys it to the Fly app `protocolsoup-counterparty`; it is not part of the GHCR publishing matrix.
- **Purpose:** the deliberately broken peer of `cmd/conformance-capture`. The capture points the hosted wallet at it, so a requirement page can show the wallet refusing an invalid protocol message, and has the verifier dereference controlled identifier documents it serves, so a page can show the verifier refusing a proof whose verification method breaks a rule.
- **Topology role:** standalone. Only the capture job calls it, for a few minutes after each deploy of `master`. The hosted wallet reaches it as an external issuer or verifier over public HTTPS, and the verifier reaches it as the host of a controlled identifier document.

Every response carries `X-Conformance-Counterparty`, a notice that it serves deliberately invalid protocol messages, plus `X-Robots-Tag: noindex, nofollow`. `robots.txt` disallows everything.

## Runtime Contract

### Ports

- `8080`: HTTP (`COUNTERPARTY_LISTEN_ADDR`). Fly terminates TLS.

### Dependencies

- None. It holds signing keys it generates at startup and scenario state in memory for the length of one exchange, so it runs as one Machine (`flyctl deploy --ha=false`).

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `COUNTERPARTY_LISTEN_ADDR` | No | `:8080` | Listen address |
| `COUNTERPARTY_BASE_URL` | Yes in production | `http://localhost:8080` | Public origin the scenario messages name as their own identifier. Must be a bare origin. |
| `BUILD_COMMIT` | Yes in production | (none) | Commit reported on `/health`; CI stages it, and the capture refuses to run unless it matches the main app's |

### Storage And Volumes

- None.

### Health And Readiness

- `GET /health` returns `{"status":"ok","commit":"<BUILD_COMMIT>"}`.

## API Surface

- `GET /`: plain-text notice of what this service is.
- `GET /health`, `GET /robots.txt`.
- `/scenarios/...` and the scenario well-known documents: one group per requirement failing case, below.

Every scenario named `<id>` is identified by `https://<host>/scenarios/<id>`. Request objects are signed ES256 with the counterparty's own key under the `decentralized_identifier:did:web:<host>:scenarios:<id>` Client Identifier Prefix, whose DID Document is `GET /scenarios/<id>/did.json`. VP-020 and the Verifier Attestation rows (VP-021 to VP-028) are the exceptions: VP-020's `client_id` uses `redirect_uri:`, and theirs uses `verifier_attestation:`. Issuer metadata sits where OpenID4VCI 1.0 Section 12.2.2 and RFC 8414 Section 3 insert the well-known path.

| Requirement | Routes | What is invalid |
|-------------|--------|-----------------|
| VP-001 | `GET /scenarios/vp-001/request` | `client_id` uses `entity_id:`, a prefix OpenID4VP 1.0 does not define, with the removed `client_id_scheme` parameter |
| VP-002 | `GET /scenarios/vp-002/request` | `client_id` uses an unrecognized prefix |
| VP-003 | `GET /scenarios/vp-003/request`, `POST /scenarios/vp-003/response` | Nothing: a valid request carrying unrecognized parameters; `/response` accepts a `state` it served, without verifying the presentation |
| VP-004 | `GET /scenarios/vp-004/request` | The signed request wrapped in JSON and served as `application/json` |
| VP-011 | `GET /scenarios/vp-011/request`, `POST /scenarios/vp-011/response` | A `transaction_data` entry of a type no wallet supports; `/response` accepts an Authorization Error Response with a `state` it served |
| VP-012 | `POST /scenarios/vp-012/request` | The returned request object's `wallet_nonce` differs from the one POSTed |
| VP-020 | `GET /scenarios/vp-020/request` | A validly signed request object whose `client_id` is `redirect_uri:` followed by its `response_uri`, a prefix that gives the wallet no key to verify it with |
| VP-021 | `GET /scenarios/vp-021/request?attestation=<JWT>` | The supplied Verifier Attestation JWT, unchanged, in a request whose `client_id` names the counterparty and not the attestation's `sub` |
| VP-022 | `GET /scenarios/vp-022/request?attestation=<JWT>` | The attested Verifier's request, signed with the counterparty's key and not the key in the attestation's `cnf` claim |
| VP-022 (`vp-022-no-jwt-header`) | `GET /scenarios/vp-022-no-jwt-header/request?attestation=<JWT>` | The same request with no `jwt` JOSE header |
| VP-023 | `GET /scenarios/vp-023/request` | Nothing in the request: its Verifier Attestation JWT comes from the counterparty's own issuer, `<host>/scenarios/vp-023/verifier-attestation`, which no wallet trusts |
| VP-023 (`vp-023-other-ca`) | `GET /scenarios/vp-023-other-ca/request?attestation=<JWT>` | An attestation with the supplied one's `iss`, signed under the counterparty's own CA |
| VP-024 | `GET /scenarios/vp-024/request?attestation=<JWT>` | The attested Verifier's request with a `response_uri` at the counterparty, which is not a `redirect_uris` entry of the attestation |
| VP-026 | `GET /scenarios/vp-026/request?attestation=<JWT>` | An attestation the counterparty signed whose `exp` passed an hour ago |
| VP-027 | `GET /scenarios/vp-027/request?attestation=<JWT>` | A JWT the counterparty signed, in the `jwt` JOSE header, whose `typ` is `JWT` |
| VP-028 | `GET /scenarios/vp-028/request?attestation=<JWT>` | An attestation the counterparty signed whose `nbf` is an hour away |
| VP-031 | `GET /scenarios/vp-031/request`, `POST /scenarios/vp-031/response` | The request is valid; `/response` accepts a `state` it served, without verifying the presentation, and answers with a `redirect_uri` that is a relative reference |
| VP-036 | `GET /scenarios/vp-036/request`, `POST /scenarios/vp-036/response` | A `direct_post` request with a `redirect_uri` beside its `response_uri`; `/response` accepts an Authorization Error Response with a `state` it served |
| VP-037 | `GET /scenarios/vp-037/request`, `POST /scenarios/vp-037/response` | A `direct_post.jwt` request whose `client_metadata` has no `jwks`; `/response` accepts an Authorization Error Response with a `state` it served |
| CW-H017 | `GET /scenarios/cw-h017/request` | An ES256 request object whose signature does not verify |
| CI-010 | `GET /scenarios/ci-010/credential-offer`, issuer and AS metadata, `POST /scenarios/ci-010/token`, `POST /scenarios/ci-010/credential` | The Credential Response carries an empty `credentials` array |
| CW-006 | `GET /scenarios/cw-006/credential-offer` | The pre-authorized grant carries an empty `tx_code` object |
| CW-010 | `GET /scenarios/cw-010/credential-offer`, issuer metadata | The offer's `authorization_server` is not in the metadata's `authorization_servers` |
| CW-024 | issuer metadata | `credential_issuer` has a trailing slash the identifier lacks |
| CW-072 | offer, issuer and AS metadata, token, `POST /scenarios/cw-072/credential` | The Credential Response is encrypted with `ECDH-ES+A256KW`, not the negotiated `ECDH-ES` |
| CW-072 (`cw-072-plaintext`) | offer, issuer and AS metadata, token, `POST /scenarios/cw-072-plaintext/credential` | The encrypted Credential Request that asked for an encrypted response is answered as plaintext `application/json`, deferring issuance |
| CW-H003 | issuer and AS metadata | The authorization server requires PAR but offers only the `plain` PKCE method |
| CW-H004 | offer, issuer and AS metadata, `POST /scenarios/cw-h004/token` | The AS metadata advertises DPoP and `attest_jwt_client_auth`; the Token Endpoint answers a DPoP-bound Token Request with `400 use_dpop_nonce` and no `DPoP-Nonce` header |
| CW-H021 | offer, issuer and AS metadata, token, `POST /scenarios/cw-h021/credential` | The SD-JWT VC is signed under the counterparty's own CA, which no wallet trusts. Its signature verifies with its `x5c` leaf, and the leaf names its `iss` |
| CW-101 | offer, issuer and AS metadata | `key_attestations_required` demands `iso_18045_high` levels a software wallet cannot back |

| CID-003 | `GET /scenarios/cid-003/keys/{key}` | The controlled identifier document's `id` is another URL than the one it is served at |
| CID-004 | `GET /scenarios/cid-004/keys/{key}` | The verification method has no `type` |
| CID-006 | `GET /scenarios/cid-006/keys/{key}` | The verification method's `controller` is another URL than its document |
| CID-008 | `GET /scenarios/cid-008/keys/{key}` | The verification method states a `revoked` time in the past |
| CID-009 | `GET /scenarios/cid-009/keys/{key}` | The verification method states an `expires` time in the past |

The `cid-*` routes serve a controlled identifier document (Controlled Identifiers v1.0, media type `application/cid`) for the key in the path: `{key}` is the base64url encoding of a P-256 public JWK with only `kty`, `crv`, `x` and `y`, and anything else is answered with `400`. The document publishes that key as the verification method `#key-1`, listed under `authentication`. The conformance client puts its own public key in the URL and names the method in the proof of a presentation it sends the verifier, so the proof is made by the matching private key and the document is the only thing wrong. The routes keep no state.

The `attestation` query parameter of the Verifier Attestation routes is a Verifier Attestation JWT (OpenID4VP 1.0 Section 12) that the issuer a wallet trusts made for its own Verifier. The conformance client reads it from the `jwt` JOSE header of a Request Object that Verifier created; a Verifier sends it to every wallet that retrieves its request. The counterparty validates nothing in it and requests nothing: it puts it in a request of its own unchanged, or copies its `iss`, `sub` and `redirect_uris` into an attestation it signs with a key and CA it generates at start. Such an attestation carries the counterparty's request-signing key in `cnf` and one `x5c` certificate naming the host of `iss`, so it differs from one a wallet accepts in its trust anchor and in what the scenario names. Without a Verifier Attestation JWT that carries `iss`, `sub` and `redirect_uris`, of at most 8192 characters, the route answers `400 invalid_request`.

Pre-authorized codes are single use and last 15 minutes; access tokens last 5 minutes. `cw-h004` never redeems its code, since its Token Endpoint only challenges. Only `cw-h021` issues a Credential, signed with a key and CA the counterparty generates at start.

## Local Use

```bash
cd backend && COUNTERPARTY_LISTEN_ADDR=:8282 COUNTERPARTY_BASE_URL=http://localhost:8282 BUILD_COMMIT=localcapture go run ./cmd/conformance-counterparty
```

The hosted wallet reaches only public https hosts other than its own issuer, so a local wallet cannot be pointed at a local counterparty. The verifier retrieves a controlled identifier document over https from public addresses only, so the `cid-*` scenarios need the deployed counterparty as well. Local capture of the wallet rows runs a local main app and wallet against the deployed counterparty: `go run ./cmd/conformance-capture -target local -port 8080 -wallet-port 8081 -production-counterparty`, or `CAPTURE_PORT=8080 CAPTURE_WALLET_PORT=8081 CAPTURE_PRODUCTION_COUNTERPARTY=true go test ./internal/conformance/capture/<package> -run TestLive`.

## Versioning And Tags

- Deployed from every push to `master` by the `deploy-counterparty` job in `.github/workflows/deploy-production.yml`, before `capture-artefacts`.
