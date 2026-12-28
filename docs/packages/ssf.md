# protocolsoup-ssf

## Service Summary

- **Image:** `ghcr.io/parlesec/protocolsoup-ssf`
- **Purpose:** Provide SSF transmitter and receiver behavior for CAEP/RISC event workflows with real SET generation and processing. Looking Glass is the run surface; this image stays independent of federation.
- **Topology role:** Can run standalone or behind `protocolsoup-gateway` as `/ssf`; includes a secondary receiver listener for push-delivery demos.
- **Discovery:** `GET /.well-known/ssf-configuration` on the issuer (`spec_version` `"1_0"`). Local/demo `issuer` may be `http://` (SSF §7.1 wants `https`). The document includes `authorization_schemes` (`urn:ietf:rfc:6749`) and `default_subjects` `"ALL"`.

## Runtime Contract

### Ports

- `8080/tcp`: primary SSF API (discovery, stream management, actions, state, proxy receiver routes).
- `8081/tcp`: standalone receiver service (`/ssf/*`) used by push-delivery scenarios.

### Dependencies

- No external services required for SET delivery.
- Optional gateway integration for single-origin routing.
- Optional `FEDERATION_SERVICE_URL` for post-CAEP MockIdP session/token revocation.

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SHOWCASE_LISTEN_ADDR` | No | `:8080` | Main API listen address |
| `SHOWCASE_BASE_URL` | No | `http://localhost:8080` | Public issuer/base URL used in SSF metadata and event context |
| `SHOWCASE_CORS_ORIGINS` | No | `http://localhost:3000,http://localhost:5173` | Allowed CORS origins |
| `SHOWCASE_ENV` | No | `development` | Runtime environment label |
| `SSF_DATA_DIR` | No | `./data` | SQLite storage directory |
| `SSF_RECEIVER_PORT` | No | `8081` | Standalone receiver listener port |
| `SSF_RECEIVER_TOKEN` | No | `(auto-generated)` | Bearer token expected by receiver push delivery. A push without it is answered 400 `authentication_failed` (RFC 8935 §2.3). |
| `SSF_AS_ISSUER` | No | `SHOWCASE_BASE_URL` + `/oauth2` | Issuer identifier of the OAuth 2.0 authorization server whose access tokens Stream Management accepts. The token's `iss` must equal it exactly (RFC 9068 §4). Set it on a split deployment, where the authorization server is another origin. |
| `SSF_AS_JWKS_URI` | No | `(empty)` | JWKS URL used to verify those access tokens. When set, Stream Management requires `Authorization: Bearer` or a Looking Glass session. |
| `SSF_AS_TOKEN_URI` | No | `SSF_AS_ISSUER` + `/token` | Token endpoint the receiver requests its `ssf.read` access token at (client credentials, client `ssf-receiver`) when `SSF_AS_JWKS_URI` is set. Set it on a split deployment, where the authorization server is reached at another address. |
| `SSF_RECEIVER_CLIENT_SECRET` | With `SSF_AS_JWKS_URI` on the split image | `(empty)` | Secret of the client `ssf-receiver`. Must equal federation's `SSF_RECEIVER_CLIENT_SECRET`. The monolith takes the secret in-process. Without it the receiver answers **503** to every SET that names no Looking Glass session. |
| `SSF_RESOURCE` | No | `SHOWCASE_BASE_URL` | JWT `aud` the Transmitter expects. Federation issues `ssf.read` / `ssf.manage` tokens with this audience. Set the same value on the federation service when it differs from the default. |
| `SSF_AS_INTROSPECT_URI` | No | `(empty)` | RFC 7662 introspection URL used to check Stream Management token revocation when MockIdP is not in-process (split `protocolsoup-ssf`). |
| `SSF_AS_INTROSPECT_CLIENT_SECRET` | With `SSF_AS_INTROSPECT_URI` | `(empty)` | Secret for authenticating to that endpoint as the resource server registration `ssf-transmitter` (HTTP Basic). Must equal federation's `SSF_TRANSMITTER_CLIENT_SECRET`. Without it every Stream Management bearer token is refused. |
| `FEDERATION_SERVICE_URL` | No | loopback from `SHOWCASE_LISTEN_ADDR` | Federation base URL for post-CAEP `revoke-subject` |
| `SSF_TO_FEDERATION_TOKEN` | No | `(empty)` | Bearer token shared with federation for that demo API. Production secret — set via `fly secrets set`, Without it the CAEP `session-revoked` demo hop returns 401. Looking Glass shows the hop with the value as `[REDACTED]`. |

### Storage And Volumes

- SSF state is persisted in SQLite under `SSF_DATA_DIR`.
- Recommended container mount: `-v ssf-data:/app/data` with `SSF_DATA_DIR=/app/data`.

### Health And Readiness

- `GET /health` on the main service.
- Receiver health/status is exposed at:
  - `GET /ssf/receiver/status` (proxy via main API)
  - `GET http://<host>:8081/ssf/status` (direct receiver listener)

## API Surface

### Discovery And Metadata

- `GET /ssf/info`
- `GET /.well-known/ssf-configuration` (served at this path only)
- `GET /.well-known/oauth-protected-resource`, or the path of `SSF_RESOURCE` (RFC 9728)
- `GET /ssf/jwks`

### Stream, Subject, And Delivery APIs

- `POST|GET|PUT|PATCH|DELETE /ssf/stream` (nested `delivery`; GET without `stream_id` returns that Receiver's stream list, including `[]`; PUT is full replace; PATCH updates the Receiver-Supplied properties its body carries; `stream_id` is a query parameter on GET and DELETE and a body member on PUT and PATCH)
- `GET|POST /ssf/status` (`stream_id` required, in the query on GET and the body on POST; status body includes `stream_id`; a stream configuration holds no `status` member)
- `POST /ssf/verify` (`stream_id` required in the body; `state` optional; 204 empty)
- `GET /ssf/subjects` (Looking Glass demo identities)
- `POST /ssf/subjects/add` (SSF §8.1.3.1; `stream_id` + RFC 9493 `subject`; 200 empty)
- `POST /ssf/subjects/remove` (SSF §8.1.3.2; `stream_id` + RFC 9493 `subject`; 204)
- `POST /ssf/poll/{stream_id}` (RFC 8936; URL is Transmitter-supplied; no more SETs than `maxEvents`, every held SET when it is omitted; a long poll of up to 10 seconds unless the body carries `returnImmediately: true`)

### Lab And Inspection APIs

- `POST /ssf/actions/{action}` -- transmitter-wide event: every enabled stream that requested the type and still includes the subject gets a SET (Looking Glass sessions stay isolated from each other)
- `GET /ssf/events`
- `GET /ssf/received`
- `GET /ssf/responses`
- `GET /ssf/event-types`
- `POST /ssf/decode`
- `GET /ssf/security-state`
- `GET /ssf/security-state/{email}`
- `POST /ssf/security-state/{email}/reset`

### Receiver Proxy APIs (Main Port -> Receiver Port)

- `POST /ssf/receiver/push`
- `GET /ssf/receiver/status`
- `GET /ssf/receiver/events`
- `GET /ssf/receiver/actions`

## Quick Start

### docker run

```bash
docker run -p 8080:8080 -p 8081:8081 \
  -e SHOWCASE_BASE_URL=http://localhost:8080 \
  -e SSF_DATA_DIR=/app/data \
  -v ssf-data:/app/data \
  ghcr.io/parlesec/protocolsoup-ssf:latest
```

### docker compose snippet

```yaml
services:
  ssf-service:
    image: ghcr.io/parlesec/protocolsoup-ssf:latest
    environment:
      - SHOWCASE_BASE_URL=http://localhost:8080
      - SSF_DATA_DIR=/app/data
      - SSF_RECEIVER_PORT=8081
      - FEDERATION_SERVICE_URL=http://federation-service:8080
      - SSF_TO_FEDERATION_TOKEN=ssf-federation-caep-lab
    ports:
      - "8080:8080"
      - "8081:8081"
    volumes:
      - ssf-data:/app/data
```

## Security Hardening

- Set `SSF_RECEIVER_TOKEN` explicitly outside local demos.
- Set `SSF_AS_JWKS_URI` (and `SSF_AS_ISSUER` when the authorization server is another origin) when Stream Management is exposed beyond Looking Glass. Tokens are RFC 9068 JWT access tokens from the OAuth 2.0 authorization server at `/oauth2` (`ssf.read` / `ssf.manage`, client credentials, 900s). Federation seeds confidential client `ssf-stream-client` for those scopes; pin `SSF_STREAM_CLIENT_SECRET` when the secret must survive restarts. On the split SSF image, set `SSF_AS_INTROSPECT_URI` and `SSF_AS_INTROSPECT_CLIENT_SECRET` so the Transmitter can check RFC 7009 revocation status; it authenticates to introspection as the resource server `ssf-transmitter`.
- Set `SSF_RECEIVER_CLIENT_SECRET` on both `ssf-service` and `federation-service`, and `SSF_AS_TOKEN_URI` on `ssf-service`, when `SSF_AS_JWKS_URI` is set. The receiver reads the stream `default` with an `ssf.read` access token as the client `ssf-receiver`, to validate the SETs that name no Looking Glass session (OpenID SSF 1.0 Sections 8.1.1.2 and 4.1.6).
- Set `SSF_TO_FEDERATION_TOKEN` on both `ssf-service` and `federation-service`.
- Keep `8081` receiver port internal unless external push testing requires exposure.
- Restrict `SHOWCASE_CORS_ORIGINS` to trusted frontend origins.
- Front the service with TLS termination for production traffic.

## Troubleshooting

- **No push events are processed:** verify receiver token alignment and `SSF_RECEIVER_PORT`. A push endpoint of your own must answer **202** with an empty body (RFC 8935 §2.2); any other response is a failed delivery.
- **Looking Glass appears empty:** mint a session with `POST /api/protocols/ssf/demo/ssf-stream-lab` and send `X-Looking-Glass-Session` on `/ssf/*` requests. The engine drops events for unknown sessions. Fire event mutates RP state; Verify stream does not.
- **Stream Management returns 401 without a Looking Glass session:** obtain a bearer token from federation using seeded client `ssf-stream-client` (`GET /oauth2/demo/clients`) with scope `ssf.read` or `ssf.manage`.
- **State resets after restart:** mount persistent storage and set `SSF_DATA_DIR`.
- **Gateway path issues:** confirm `SSF_SERVICE_URL` points to this service in gateway config.

## Versioning And Tags

- `latest` is published from default-branch builds.
- `sha-*` tags are emitted per build for immutable traceability.
- release tags publish semver variants (`vX.Y.Z`, `vX.Y`, `vX`).

## Related Docs

- Package index: [README.md](README.md)
- Protocol implementation details: [../../backend/internal/protocols/ssf/README.md](../../backend/internal/protocols/ssf/README.md)
- Gateway integration: [gateway.md](gateway.md)
