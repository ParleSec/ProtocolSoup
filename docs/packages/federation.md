# protocolsoup-federation

## Service Summary

- **Image:** `ghcr.io/parlesec/protocolsoup-federation`
- **Purpose:** Run OAuth 2.0, OpenID Connect, SAML 2.0, OID4VCI, OID4VP, agentic registration, and the MCP server in one service runtime.
- **Topology role:** Core protocol service; can run standalone or behind `protocolsoup-gateway`.

## Runtime Contract

### Ports

- `8080/tcp`: protocol endpoints, API index, and health checks.

### Dependencies

- No external database is required for a development/demo run.
- Production requires a reachable TLS-protected Redis service for atomic
  `private_key_jwt` assertion replay reservations.
- Optional companion services:
  - `protocolsoup-gateway` for unified routing, and for the protocol list the MCP catalog tools read (`GATEWAY_SERVICE_URL`).
  - `protocolsoup-wallet` for OID4VP wallet callback automation.

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SHOWCASE_LISTEN_ADDR` | No | `:8080` | Listen address |
| `SHOWCASE_BASE_URL` | No | `http://localhost:8080` | Public issuer/base URL used in tokens and endpoint URLs; use HTTPS to enable RFC 8414 metadata |
| `SHOWCASE_CORS_ORIGINS` | No | `http://localhost:3000,http://localhost:5173` | Allowed CORS origins |
| `SHOWCASE_ENV` | No | `development` | Runtime environment label |
| `SHOWCASE_MOCK_IDP` | No | `true` | Enable built-in mock identity provider |
| `SHOWCASE_DATA_DIR` | No | `(none)` | Enables durable VC issuer PKI and verifier-session persistence, and persists the SAML IdP and SP signing keys and certificates under `saml/` |
| `OAUTH2_REPLAY_REDIS_URL` | Demo and production | In-memory in development/tests | Shared Redis URL for atomic client-assertion replay protection. Production requires `rediss://`; demo and production fail startup if the store is missing or unreachable. Also backs the RFC 9449 DPoP proof `jti` replay stores for both oauth2 and OID4VCI (distinct key prefix and instance from the `private_key_jwt` store). |
| `SHOWCASE_DPOP_NONCE_REQUIRED` | No | `false` | Enables the RFC 9449 §8 server-provided nonce challenge at oauth2's `/oauth2/token` and OID4VCI's own `/oid4vci/token` and `/oid4vci/par`. The hosted deployment sets it to `true`. |
| `SHOWCASE_DPOP_RESOURCE_NONCE_REQUIRED` | No | `false` | Enables the RFC 9449 §9 resource-server nonce challenge, as a separate nonce space, at `/oauth2/resource`, `/oid4vci/credential`, `/oid4vci/deferred_credential`, and `/oid4vci/notification`. The hosted deployment sets it to `true`. |
| `MOCKIDP_ALICE_PASSWORD` | No | `(auto-generated)` | Demo user password override |
| `MOCKIDP_BOB_PASSWORD` | No | `(auto-generated)` | Demo user password override |
| `MOCKIDP_ADMIN_PASSWORD` | No | `(auto-generated)` | Demo user password override |
| `MOCKIDP_DEMO_CLIENT_SECRET` | No | `(auto-generated)` | OAuth/OIDC demo-app client secret override |
| `MOCKIDP_MACHINE_CLIENT_SECRET` | No | `(auto-generated)` | OAuth machine-client secret override |
| `SSF_STREAM_CLIENT_SECRET` | No | `(auto-generated)` | Secret for the seeded `ssf-stream-client` Stream Management client. Pin in production so the secret survives restarts. |
| `SSF_RESOURCE` | No | `SHOWCASE_BASE_URL` | Audience written into `ssf.read` / `ssf.manage` client-credentials tokens |
| `SSF_RECEIVER_CLIENT_SECRET` | With a split SSF service | `(auto-generated)` | Secret for the seeded `ssf-receiver` client (`client_credentials`, `ssf.read`), which the receiver beside the SSF Transmitter reads its Stream Configuration data with. Set it to the SSF service's `SSF_RECEIVER_CLIENT_SECRET`. |
| `SSF_TRANSMITTER_CLIENT_SECRET` | With a split SSF service | `(auto-generated)` | Secret for the seeded resource server registration `ssf-transmitter`, which the split SSF Transmitter uses at `/oauth2/introspect`. Set it to the SSF service's `SSF_AS_INTROSPECT_CLIENT_SECRET`. |
| `SCIM_CLIENT_SECRET` | No | `(auto-generated)` | Secret for the seeded `scim-client` (`client_credentials`, `scim.read` / `scim.write`). Pin in production so the secret survives restarts. |
| `SCIM_SERVICE_PROVIDER_CLIENT_SECRET` | With a split SCIM service | `(auto-generated)` | Secret for the seeded resource server registration `scim-service-provider`, which the split SCIM service uses at `/oauth2/introspect`. |
| `SCIM_RESOURCE` | No | `{SHOWCASE_BASE_URL}/scim/v2` | Resource indicator placed in `aud` of access tokens issued for `scim.read` and `scim.write`. |
| `GATEWAY_SERVICE_URL` | Behind a gateway | `(none)` | Base URL of `protocolsoup-gateway`. The MCP tools `list_protocols`, `list_protocol_flows`, and `describe_protocol_flow` read the protocol list there, so they cover every service behind the gateway. Unset, they cover this service's protocols only. |
| `SHOWCASE_PALETTE_DB` | Production | `/app/palette.db` in the image | Palette index. Supplies the requirement explainers served at `/api/conformance/*`. |
| `CONFORMANCE_REPORT` | No | `(none)` | Conformance report for this build, served at `/api/conformance/*`. |
| `CONFORMANCE_ARTEFACTS` | No | `(none)` | Exchanges captured from this build, served at `/api/conformance/*` and by the MCP tool `fetch_artefact`. |
| `CONFORMANCE_PUBLISHED_EXAMPLES` | No | `(none)` | Examples the running deployment published before this build replaced it. |

### Storage And Volumes

- Stateless by default.
- If `SHOWCASE_DATA_DIR` is set, mount a persistent volume (for example `/app/data`) to keep VC-related state across restarts.

### Health And Readiness

- `GET /health` returns runtime health.
- `GET /api` returns protocol and endpoint index metadata.
- Container healthchecks typically probe `/health`.

## API Surface

Every `GET` endpoint also answers `HEAD`: the same response without content (RFC 9110 Section 9.3.2).

### Health And Index

- `GET /health`
- `GET /api`
- `GET /api/.well-known/jwks.json` (the service's JWK Set)

### OAuth 2.0

- `GET|POST /oauth2/authorize` (`response_type=code`, or `token` for the implicit grant; fragment access token, no refresh token)
- `POST /oauth2/device/authorize` (RFC 8628 device authorization)
- `GET|POST /oauth2/device` (RFC 8628 verification URI)
- `POST /oauth2/token`
- `GET /.well-known/oauth-authorization-server/oauth2`
- `GET /.well-known/oauth-protected-resource/oauth2/resource`, and the path of each other identifier these tokens carry in `aud` (`SSF_RESOURCE`, `SCIM_RESOURCE`; RFC 9728)
- `POST /oauth2/introspect` (RFC 7662; the caller authenticates with a client password, a public client is refused with `invalid_client`, and an authenticated caller is told a token is active only when it is the token's `client_id` or a resource server its `aud` names)
- `GET /oauth2/resource` (protected resource; RFC 9068 §4 validation)
- `POST /oauth2/revoke` (RFC 7009; revokes a token only for the client it was issued to, answers 200 for an invalid token, refuses any other client with `invalid_grant`, and refuses a JWT that is neither a refresh token nor an access token with `unsupported_token_type`)
- `GET /oauth2/demo/users`
- `GET /oauth2/demo/clients`
- `POST /oauth2/demo/clients/machine-client-pkjwt/jwks`
- `POST /oauth2/demo/caep/revoke-subject` (SSF receiver CAEP hook; bearer `SSF_TO_FEDERATION_TOKEN`; a 401 carries `WWW-Authenticate: Bearer`)

The OAuth token endpoint supports `private_key_jwt` for the
`client_credentials` grant with RS256, ES256, and EdDSA assertions. Access
tokens follow RFC 9068: the `typ` header is `at+jwt`, `iss` is
`SHOWCASE_BASE_URL` + `/oauth2`, `client_id` names the client, and `aud` names
one protected resource. Client
credentials tokens that include `ssf.read` or `ssf.manage` last 900 seconds and
use `SSF_RESOURCE` (default `SHOWCASE_BASE_URL`) as `aud` so the SSF Transmitter
can validate them as a resource server. The
browser registration endpoint requires the session's one-time-returned owner
capability, accepts one public JWK Set while the session is active, creates the
real isolated client ID, expires it after 10 minutes, and returns the exact
token endpoint audience. There is no seeded `private_key_jwt` client. RSA keys
must use an odd modulus of at least 2048 bits and a valid odd exponent.
Production replay reservations are globally atomic in Redis through the
assertion's `exp` plus skew; store outages fail closed. Authorization server
metadata is emitted only when `SHOWCASE_BASE_URL` is a pathless HTTPS origin,
as RFC 8414 and the root-mounted route topology require.

The token endpoint also accepts an optional `DPoP` proof header (RFC 9449).
When present and valid, the issued access token is bound to the proof's key
via a `cnf.jkt` claim and the response's `token_type` is `DPoP` instead of
`Bearer`; for the `authorization_code` grant, a DPoP-bound token issued to a
public client also binds the issued refresh token to the same key. Absent
that header, every Bearer flow is unchanged. Metadata advertises the
accepted proof algorithms under `dpop_signing_alg_values_supported`.

### OpenID Connect

- `GET /.well-known/openid-configuration` (the Issuer followed by the well-known path; OIDC Discovery 1.0 Section 4)
- `GET /oidc/.well-known/jwks.json`
- `GET /oidc/authorize`
- `POST /oidc/token`
- `GET|POST /oidc/userinfo`

### Agentic Registration

- `GET /.well-known/oauth-authorization-server/agentauth` (RFC 8414 metadata; the issuer is `SHOWCASE_BASE_URL` + `/agentauth`)
- `POST /agentauth/identity`
- `POST /agentauth/identity/claim`, `POST /agentauth/identity/claim/complete`, `GET /agentauth/claim`
- `POST /agentauth/token` (RFC 7523 JWT bearer grant)
- `POST /agentauth/revoke`

### MCP Server

- `POST /mcp` (Streamable HTTP, MCP revision `2026-07-28`; `GET` and `DELETE` answer 405)
- `GET /mcp/server-card` (SEP-2127 Server Card)
- `GET /.well-known/ai-catalog.json` (AI Catalog naming the card)

Behind a gateway, set `GATEWAY_SERVICE_URL` so the catalog tools cover every
service's protocols.

### Requirement Catalogue

- `GET /api/conformance/specs`, `GET /api/conformance/specs/{specId}`
- `GET /api/conformance/requirements/{id}`, `GET /api/conformance/requirements/{id}/artefacts`
- `GET /api/conformance/examples`, `GET /api/conformance/examples/{id}`
- `GET /api/conformance/sitemap`

### SAML 2.0

The IdP and SP are separate entities; each entityID is its metadata URL.

- `GET /saml/idp/metadata`, `GET /saml/sp/metadata`
- `GET|POST /saml/idp/sso`, `POST /saml/idp/login`, `GET /saml/idp/initiate`, `GET /saml/idp/logout`
- `POST /saml/sp/acs` (HTTP-POST only), `GET /saml/sp/login`, `GET /saml/sp/logout`
- `GET|POST /saml/idp/slo`, `GET|POST /saml/sp/slo`
- `GET /saml/demo/sessions`

### Verifiable Credentials (Mounted Modules)

- `GET /.well-known/openid-credential-issuer/oid4vci`
- `GET /.well-known/oauth-protected-resource/oid4vci` (RFC 9728)
- `POST /oid4vci/*`
- `POST /oid4vp/request/create`
- `GET|POST /oid4vp/request/{requestID}`
- `GET /oid4vp/verifier-attestation-ca.cer`
- `GET /oid4vp/request-signer-ca.cer`
- `POST /oid4vp/response`
- `GET /oid4vp/result/{requestID}`

## Quick Start

### docker run

```bash
docker run -p 8080:8080 \
  -e SHOWCASE_BASE_URL=http://localhost:8080 \
  -e SHOWCASE_DATA_DIR=/app/data \
  -v federation-data:/app/data \
  ghcr.io/parlesec/protocolsoup-federation:latest
```

### docker compose snippet

```yaml
services:
  federation-service:
    image: ghcr.io/parlesec/protocolsoup-federation:latest
    ports:
      - "8080:8080"
    environment:
      - SHOWCASE_BASE_URL=http://localhost:8080
      - SHOWCASE_DATA_DIR=/app/data
    volumes:
      - federation-data:/app/data
```

## Security Hardening

- Set `SHOWCASE_BASE_URL` to your external HTTPS origin.
- Keep `SHOWCASE_BASE_URL` pathless and omit a trailing slash.
- Set `OAUTH2_REPLAY_REDIS_URL` to a platform-managed `rediss://` secret in production.
- Restrict `SHOWCASE_CORS_ORIGINS` to trusted production origins.
- Override autogenerated mock credentials in shared environments.
- Keep services on private networks when fronted by a gateway or reverse proxy.
- Persist VC state (`SHOWCASE_DATA_DIR`) on protected storage if replay/audit continuity matters.

## Troubleshooting

- **OIDC discovery issuer mismatch:** ensure `SHOWCASE_BASE_URL` matches the URL clients call.
- **Login succeeds but client exchange fails:** verify demo client secret via `/oauth2/demo/clients`.
- **SSF Stream Management returns 401 with a bearer token:** confirm the token was issued for `ssf-stream-client` with `ssf.read` or `ssf.manage` (`GET /oauth2/demo/clients`) and that `SSF_AS_JWKS_URI` matches this authorization server.
- **OID4VP result not found after restart:** configure persistent `SHOWCASE_DATA_DIR`.
- **Browser CORS errors:** check `SHOWCASE_CORS_ORIGINS` includes the frontend origin.

## Versioning And Tags

- `latest` is published from default-branch builds.
- `sha-*` tags are emitted per build for immutable traceability.
- release tags publish semver variants (`vX.Y.Z`, `vX.Y`, `vX`).

## Related Docs

- Package index: [README.md](README.md)
- API contract: [../../openapi/v1/federation.yaml](../../openapi/v1/federation.yaml)
- OID4VCI module notes: [oid4vci.md](oid4vci.md)
- OID4VP module notes: [oid4vp.md](oid4vp.md)
- Standalone VC service: [vc.md](vc.md)
