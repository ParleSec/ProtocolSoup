# Shared Signals Framework (SSF) Implementation

A standards-based implementation of the [OpenID Shared Signals Framework](https://openid.net/specs/openid-sharedsignals-framework-1_0.html) for real-time security event sharing between identity providers and relying parties.

## Overview

This implementation provides:

- **Transmitter**: Generates and delivers Security Event Tokens (SETs) to receivers
- **Receiver**: Validates, processes, and executes response actions based on received SETs
- **Action Executor**: Performs real security state changes (session revocation, account disabling, etc.)
- **Looking Glass session**: RP posture and event storage are scoped by `X-Looking-Glass-Session`, not by claims inside the SET

## Service Deployment

The SSF implementation runs as its own service in the split backend architecture. It can be used:

- **Behind the gateway** (recommended): `/ssf/*` is proxied through the gateway so the frontend uses a single base URL.
- **Standalone**: run the SSF service by itself and call `/ssf/*` directly.

The service also starts a **standalone receiver** on `SSF_RECEIVER_PORT` (default `8081`) for push delivery demos.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              SSF Architecture                               │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────┐         SET (JWT)          ┌─────────────────────────┐ │
│  │   TRANSMITTER   │ ─────────────────────────> │       RECEIVER          │ │
│  │   (Port 8080)   │         Push/Poll          │   (Internal Endpoint)   │ │
│  │                 │                            │                         │ │
│  │ • Event Gen     │                            │ • JWKS Fetch            │ │
│  │ • SET Signing   │                            │ • Signature Verify      │ │
│  │ • Delivery      │                            │ • Session Extraction    │ │
│  └────────┬────────┘                            └───────────┬─────────────┘ │
│           │                                                 │               │
│           │                                                 │               │
│           V                                                 V               │
│  ┌─────────────────┐                            ┌─────────────────────────┐ │
│  │    STORAGE      │                            │   ACTION EXECUTOR       │ │
│  │   (SQLite)      │                            │   (RP on this service)  │ │
│  │                 │                            │                         │ │
│  │ • Streams       │                            │ • Session Revocation    │ │
│  │ • Subjects      │                            │ • Account Disable/Enable│ │
│  │ • Events        │                            │ • Token Invalidation    │ │
│  │ • Sessions      │                            │ • Password Reset        │ │
│  └─────────────────┘                            └─────────────────────────┘ │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Session-Based Isolation

Looking Glass owns the session. SSF does not mint a parallel `ssf_session_id`. Spec Stream Management is addressed by `stream_id` ([SSF] §8.1.1). `X-Looking-Glass-Session` is a presentation-layer filter that tags lab streams; it is not a substitute for `stream_id` on `/ssf/stream`, `/ssf/status`, or `/ssf/verify`.

1. **Session ID**: Looking Glass `POST /api/protocols/ssf/demo/{flow}` returns an owned session. Catalog flow IDs are presets into that same Looking Glass session.
2. **Header Propagation**: Client and lab hops send `X-Looking-Glass-Session` (query `lg_session` when headers cannot be set). Push delivery copies that header only when the destination is the internal receiver. External `endpoint_url` values do not receive it. The SET itself MUST NOT carry the session id (RFC 8417).
3. **Database Storage**: Session ID is stored in `events.session_id` and `streams.session_id`, not in SET claims.
4. **RP state**: `ReceiverActionExecutor` keys posture as `sessionID:email` in SQLite on this service. Alice/Bob emails match MockIdP users for identifier continuity only.

```
Frontend                    SSF service                  Receiver (8081)
   │                           │                           │
   │  X-Looking-Glass-Session  │                           │
   │ ─────────────────────────>│                           │
   │                           │                           │
   │                           │  SET + same session hdr   │
   │                           │ ─────────────────────────>│
   │                           │                           │
   │                           │                           │ Extract sessionID
   │                           │                           │ from the header, not the SET
   │                           │                           │
   │                           │                           │ Update state for
   │                           │                           │ "sess_abc:alice@..."
   │                           │                           │
```

## Supported Events

### CAEP (Continuous Access Evaluation Profile)

| Event | URI | Description |
|-------|-----|-------------|
| Session Revoked | `session-revoked` | Single session terminated |
| Token Claims Change | `token-claims-change` | Token claims modified |
| Credential Change | `credential-change` | User credentials updated |
| Assurance Level Change | `assurance-level-change` | Authentication assurance changed |
| Device Compliance Change | `device-compliance-change` | Device compliance status changed |

### RISC (Risk Incident Sharing and Coordination)

| Event | URI | Description |
|-------|-----|-------------|
| Account Disabled | `account-disabled` | Account suspended |
| Account Enabled | `account-enabled` | Account reactivated |
| Account Purged | `account-purged` | Account permanently deleted |
| Identifier Changed | `identifier-changed` | Primary identifier modified |
| Credential Compromise | `credential-compromise` | Credentials potentially exposed |

Lab action `sessions-revoked` emits CAEP `session-revoked` for all sessions (RISC §2.11).

## API Endpoints

### Configuration & Discovery

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/info` | GET | Plugin information |
| `/.well-known/ssf-configuration` | GET | SSF transmitter metadata (issuer insertion, SSF §7.2). Served at this path only; `/ssf/.well-known/ssf-configuration` answers **404** |
| `/.well-known/oauth-protected-resource`, or the path of `SSF_RESOURCE` | GET | RFC 9728 metadata: the `aud`, issuer and scopes of Stream Management access tokens |
| `/ssf/jwks` | GET | Public keys for SET verification |

Local/demo `issuer` may be `http://` (SSF §7.1 wants `https`). Same lab TLS story as other ProtocolSoup services.

### Stream Management (SSF §8.1.1)

When `SSF_AS_JWKS_URI` is set, these endpoints require `Authorization: Bearer` with `ssf.read` or `ssf.manage`, or a Looking Glass session header. The Transmitter runs the RFC 9068 §4 checks (`typ` header `at+jwt`, `iss` equal to `SSF_AS_ISSUER`, which defaults to `SHOWCASE_BASE_URL` + `/oauth2`, `aud` containing `SSF_RESOURCE`, signature, expiry), then scope and revocation status (in-process MockIdP, or `SSF_AS_INTROSPECT_URI` on the split SSF image, where it authenticates as the resource server `ssf-transmitter` with `SSF_AS_INTROSPECT_CLIENT_SECRET`). Federation seeds confidential client `ssf-stream-client` for those scopes (`GET /oauth2/demo/clients`), and confidential client `ssf-receiver` (`ssf.read`) for the built-in receiver. The stream `default` belongs to `ssf-receiver` then, and to the Receiver that presents no credentials when `SSF_AS_JWKS_URI` is unset.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/stream` | POST | Create a new stream (**201**; nested `delivery`; default method poll if omitted) |
| `/ssf/stream` | GET | List this Receiver's streams, or one stream with `?stream_id=`. A stream configuration holds the members of SSF §8.1.1; its status is read at `/ssf/status` |
| `/ssf/stream` | PUT | Replace the Receiver-Supplied properties (`stream_id` in the body; SSF §8.1.1.4) |
| `/ssf/stream` | PATCH | Update the Receiver-Supplied properties the body carries (`stream_id` in the body; SSF §8.1.1.3) |
| `/ssf/stream` | DELETE | Delete a stream (`stream_id` query parameter; **204**; SSF §8.1.1.5) |

A request names its stream where its section puts `stream_id`: the query for `GET` and `DELETE` on `/ssf/stream` and `GET /ssf/status`, the JSON body for every other request. One that carries it anywhere else is answered **400**. A `PATCH` updates each of `delivery`, `events_requested` and `description` that its body carries, an empty value included (`"description": ""` removes the description), and leaves the others as they are. A `PUT` replaces all three, so one it omits is removed and an omitted `delivery` makes the stream a poll stream ([SSF] §8.1.1.1).

Every stream configuration states `min_verification_interval` `10` ([SSF] §8.1.1, `MinVerificationInterval`), the interval the Verification Endpoint enforces. `PATCH` and `PUT` on `/ssf/stream` answer **400** when the body carries a Transmitter-Supplied property (`iss`, `aud`, `events_supported`, `events_delivered`, `min_verification_interval` or `inactivity_timeout`) with a value other than the stream's ([SSF] §8.1.1.3 and §8.1.1.4, `transmitterSuppliedMismatch`).

Every stream a Receiver creates carries `inactivity_timeout` `86400` ([SSF] §8.1.1). A poll on the stream, or a Stream Management request that names it (a `GET /ssf/stream` list counts for each stream it returns), restarts the timer. An hourly pass deletes the streams whose timer has passed, with their subjects, RP state and held SETs. The stream `default`, which the Transmitter configures for its built-in Receiver, has no `inactivity_timeout` and is not deleted. `PATCH` and `PUT` answer **400** when `iss`, `events_delivered` or `inactivity_timeout` is present with a value other than the stream's ([SSF] §8.1.1.3, §8.1.1.4).

A SET is signed once, when it is issued. A poll returns an unacknowledged SET only while the key its `kid` names is in `/ssf/jwks`; after that the Transmitter discards it (RFC 8936 §2). The package declares the timeout as a signed lifetime (`crypto.DeclareSignedLifetime`), so a retired key stays in the JWK Set at least that long.

The Transmitter keeps a SET only until its delivery is settled and then deletes the row (RFC 8936 §2 and §2.2, RFC 8935 §2). A pushed SET is settled when the SET Recipient acknowledges it with **202**, or when the Transmitter stops transmitting it: after a response it does not transmit again for, or after three attempts. It transmits a SET again only after no response, a 5xx, a 408 or a 429 (RFC 8935 §2); a 400 or any other response ends the delivery. A polled SET is settled when its Recipient names it in `ack` or `setErrs` on that stream's own poll URL. `GET /ssf/events` lists the SETs still held, and `POST /ssf/actions/{action}` returns the SET it made as `set_token`. A SET still held on an enabled push stream is one whose push was cut off, by the process stopping for one; the hourly pass pushes it again (`Transmitter.RetransmitInterruptedPushes`), which settles it either way.

### Stream Status & Verification (SSF §8.1.4)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/status` | GET | Get stream status (`stream_id` query parameter; `{stream_id, status}`) |
| `/ssf/status` | POST | Update stream status (`stream_id` in the body; enabled/paused/disabled) |
| `/ssf/verify` | POST | Trigger verification SET (`stream_id` in the body; `state` optional; **204**; **400** on a disabled stream; **429** inside `min_verification_interval`) |

`POST /ssf/status` is the only place the status is set; `status` in a `PATCH /ssf/stream` body is ignored. What the Transmitter does in each status follows [SSF] §8.1.2.1 (`Transmitter.GenerateEvent`, `Transmitter.SetStreamStatus`, `handlePoll`):

- `paused`: nothing is pushed, and a poll is answered with an empty `sets` (its `ack` / `setErrs` are still recorded). Events fired and Verification Events requested meanwhile are signed and held. When the stream is enabled again a push stream is sent the held SETs oldest first, and a poll stream returns them on its next poll.
- `disabled`: the SETs held for the stream are dropped, no SET is made for it, a poll is answered with an empty `sets`, and a verification request is answered **400**.

### Subject Management

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/subjects` | GET | List Looking Glass demo identities |
| `/ssf/subjects/add` | POST | Add Subject (`stream_id` + RFC 9493 `subject`; **200** empty) |
| `/ssf/subjects/remove` | POST | Remove Subject (`stream_id` + RFC 9493 `subject`; **204**) |

### Event Triggers

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/actions/{action}` | POST | Trigger a security event for every eligible stream |

A security event is a Transmitter-wide fact. POST `/ssf/actions/{action}`
delivers a SET to every **enabled** stream that listed the event in
`events_requested` and has not removed the subject, and holds one for every
**paused** stream that did. Looking Glass sessions
are not mixed: a Fire in session A does not queue SETs on session B's stream.
OAuth Stream Management Receivers (empty `session_id`), including OIDF poll
streams, are included.

**Request Body:**
```json
{
  "subject_identifier": "alice@example.com",
  "reason": "Optional reason for the action",
  "initiator": "admin"
}
```

### Event Delivery

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/stream` | PUT | Replace stream configuration (SSF §8.1.1.4) |
| `/ssf/receiver/push` | POST | Push delivery endpoint (RFC 8935; **202**) |
| `/ssf/poll/{stream_id}` | POST | Poll for pending events (RFC 8936; Transmitter-supplied URL) |

A poll returns no more SETs than its `maxEvents` and sets `moreAvailable` when it holds more; one that states no `maxEvents` returns every SET held for the stream (RFC 8936 §2.2, `noSETLimit`). A poll with `maxEvents` `0` returns no SET, with `moreAvailable` `true` while the stream holds one (§2.3). A poll is a long poll unless its body carries `returnImmediately: true` (RFC 8936 §2.2 and §2.5). While the Transmitter has no SET it may transmit over the stream, `handlePoll` holds the request open for `PollTimeout` (10 seconds) and answers as soon as one is available: `Transmitter.AwaitTransmittableSET` waits on `Storage.Changed`, which is signalled when a SET is stored or a stream is updated or deleted. The wait does not depend on `maxEvents` (§2.4.2), the `ack` and `setErrs` of the request are recorded before it, and a `paused` or `disabled` stream has no SET available. `PollTimeout` is shorter than the 15-second write timeout of the servers that carry the response. A held poll is one request under the service's limit of 100 requests a minute for each client network (`core.Server`), so one network holds at most 100 polls open.

### Held SETs & Logs

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/events` | GET | SETs the Transmitter holds for delivery on the stream |
| `/ssf/received-events` | GET | Get received events log |
| `/ssf/response-actions` | GET | Get response actions log |

### Security State

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/security-state` | GET | Get all user security states |
| `/ssf/security-state/{email}` | GET | Get security state for user |
| `/ssf/security-state/{email}/reset` | POST | Reset user security state |

### SET Inspection

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/decode` | POST | Decode a SET token |
| `/ssf/event-types` | GET | Get all supported event types |

## Code Structure

```
ssf/
├── plugin.go           # Main plugin, registers routes, manages lifecycle
├── storage.go          # SQLite persistence for streams, subjects, events, received SETs
├── transmitter.go      # Event generation and delivery
├── receiver.go         # Shared receiver types, constants, and event processing
├── receiver_service.go # Standalone receiver service (real HTTP, JWKS fetch, signature verification)
├── http_capture.go     # HTTP exchange capture types for traffic visibility
├── action_executor.go  # Executes real security state changes
├── handlers.go         # HTTP request handlers
├── set.go              # SET encoding/decoding (RFC 8417)
├── events.go           # Event type definitions and metadata
└── README.md           # This file
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SSF_DATA_DIR` | Directory for SQLite data | `./data` |
| `SSF_RECEIVER_PORT` | Standalone receiver port | `8081` |
| `SSF_RECEIVER_TOKEN` | Bearer token for receiver push; a push without it is answered 400 `authentication_failed` (RFC 8935 §2.3) | (auto-generated) |
| `SSF_AS_TOKEN_URI` | Token endpoint the receiver requests its `ssf.read` access token at when `SSF_AS_JWKS_URI` is set | `SSF_AS_ISSUER` + `/token` |
| `SSF_RECEIVER_CLIENT_SECRET` | Secret of the receiver's client `ssf-receiver` on the split SSF image; the monolith takes it in-process | (empty) |

When running behind the gateway, set `SHOWCASE_BASE_URL` to the gateway URL so metadata uses the shared origin.

## Key Components

### Storage (`storage.go`)

SQLite-based persistence with session support:

```go
// Session-specific stream
stream, err := storage.GetSessionStream(ctx, sessionID, baseURL, deliveryEndpoint, bearerToken)

// Seed demo data for a session
storage.SeedSessionDemoData(ctx, sessionID, baseURL, deliveryEndpoint, bearerToken)

// Restart a stream's inactivity timeout on Receiver activity
storage.RecordReceiverActivity(ctx, streamID, time.Now())

// Delete the streams whose inactivity_timeout has passed
deleted, err := storage.DeleteInactiveStreams(ctx, time.Now())

// Stop holding SETs of a stream whose delivery is settled
settled, err := storage.DeleteEvents(ctx, streamID, []string{jti})

// Receiver: store a validated SET, or learn it is a retransmission
firstReceivedAt, repeated, err := storage.PersistReceivedSET(ctx, received)
```

### Transmitter (`transmitter.go`)

Generates and delivers SETs:

```go
// Trigger with session isolation
event, err := transmitter.TriggerSessionsRevokedWithSession(
    ctx, streamID, sessionID, subject, reason, initiator,
)

// Delivery methods
// - Push: HTTP POST to receiver endpoint
// - Poll: Events queued for retrieval
```

### Receiver (`receiver.go`, `receiver_service.go`)

Validates and stores each SET, answers for it, then acts on it:

```go
// Pushed SET (RFC 8935): POST /ssf/push on the receiver listener, with the
// session ID in the X-Looking-Glass-Session header.
// Polled SET (RFC 8936): the SETs a session's poller acknowledged.
receiver.ActOnAcknowledgedSETs(ctx, acknowledged)

// RFC 8935 §2 validation, each failure answered with its registered error code:
// typ secevent+jwt and no sub or exp, per the profile of OpenID SSF 1.0 §4.1,
// and an nbf that has passed (invalid_request),
// signature by the key the Transmitter's JWK Set holds for the kid
// (invalid_key), iss equal to the Transmitter's Issuer and to the iss of each
// of this receiver's streams (invalid_issuer, OpenID SSF 1.0 §4.1.6), aud
// holding this receiver's identifier {baseURL}/receiver (invalid_audience)

// What the receiver validates a SET against comes from the Transmitter:
// the Transmitter Configuration Metadata at the well-known path of its Issuer
// (issuer identical to the Issuer, §7.2.4), the JWK Set at the jwks_uri the
// metadata gives, and its Stream Configuration data at the
// configuration_endpoint the metadata gives (each iss equal to the Issuer,
// §8.1.1.2). It reads the streams as the Looking Glass session the delivery
// names, or with the ssf.read access token of its client ssf-receiver where
// Stream Management requires one. Data that cannot be obtained and validated
// is answered with 503 and no SET error code; no stream of this receiver with
// access_denied. Requests go only to the Issuer's origin, with no redirects.

// jti, iat and events are REQUIRED (RFC 8417 §2 and §2.2; invalid_request):
// jti a string, iat a number (RFC 7519 §4.1.6), events a JSON object with at
// least one member, each named by a URI and holding a JSON object.
// The age of a SET is not limited: a SET held for a paused stream or
// retransmitted arrives long after it was issued.

// A validated SET is stored in the receiver_sets table before the receiver
// answers 202, and acted on after the response is sent (RFC 8935 §2). A polled
// SET is acted on once its poller has acknowledged it (RFC 8936 §2.4), never
// one it reported in setErrs. SETs stored and not acted on when the service
// stopped are acted on at the next start. A SET the receiver cannot store is
// answered 503 with no SET error code, and Looking Glass shows
// "Receiver: SET validated and not stored".
receiver.ActOnStoredSETs(ctx)

// A SET the receiver already holds is answered 202 again, as RFC 8935 §2 has
// a retransmitted SET answered, and is acted on once. The receiver tells one
// by its jti (RFC 8417 §2.2). It keeps a SET while the key its kid names is in
// the Transmitter's JWK Set, the period in which the SET can be retransmitted.

// Reads of the receiver's logs and of RP state wait for the actions under way
receiver.AwaitActions()

// Execute real actions
actionExecutor.RevokeUserSessionsForSession(ctx, sessionID, email)
```

### Action Executor (`action_executor.go`)

Performs real security state changes:

```go
type ActionExecutor interface {
    // Session-aware methods
    RevokeUserSessionsForSession(ctx, sessionID, email string) error
    DisableUserForSession(ctx, sessionID, email string) error
    EnableUserForSession(ctx, sessionID, email string) error
    ForcePasswordResetForSession(ctx, sessionID, email string) error
    InvalidateTokensForSession(ctx, sessionID, email string) error
    
    // State management
    GetUserStateForSession(sessionID, email string) (*UserSecurityState, error)
    ResetUserStateForSession(sessionID, email string, sessions int)
    InitSessionUserStates(sessionID string)
}
```

### SET Token Structure (`set.go`)

RFC 8417 compliant Security Event Token:

```json
{
  "iss": "https://protocolsoup.com",
  "aud": ["https://protocolsoup.com/receiver"],
  "iat": 1704825600,
  "jti": "unique-event-id",
  "sub_id": {
    "format": "email",
    "email": "alice@example.com"
  },
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
      "subject": { "format": "email", "email": "alice@example.com" },
      "event_timestamp": 1704825600,
      "reason": "Security incident detected",
      "initiating_entity": "admin"
    }
  }
}
```

## Testing

### Manual API Test

```bash
# Set Looking Glass session header
SESSION_ID="test-session-123"

# 1. Initialize session (get subjects)
curl -H "X-Looking-Glass-Session: $SESSION_ID" http://localhost:8080/ssf/subjects

# 2. Check initial state
curl -H "X-Looking-Glass-Session: $SESSION_ID" \
  http://localhost:8080/ssf/security-state/alice%40example.com

# 3. Trigger event
curl -X POST -H "X-Looking-Glass-Session: $SESSION_ID" \
  -H "Content-Type: application/json" \
  -d '{"subject_identifier": "alice@example.com"}' \
  http://localhost:8080/ssf/actions/sessions-revoked

# 4. Verify state changed
curl -H "X-Looking-Glass-Session: $SESSION_ID" \
  http://localhost:8080/ssf/security-state/alice%40example.com
```

### Expected Flow

1. **Event Trigger** → Transmitter creates SecurityEvent with sessionID stored in DB
2. **SET Generation** → Encoder creates a spec-compliant SET (no custom claims)
3. **Push Delivery** → HTTP POST to `/ssf/receiver/push` with `X-Looking-Glass-Session` header
4. **SET Verification** → Receiver retrieves the Transmitter Configuration Metadata, verifies the signature with the JWK Set at its `jwks_uri`, reads its Stream Configuration data, then validates `iss` and `aud`
5. **Storage and response** → Receiver stores the SET and answers **202** with an empty body
6. **Retransmission** → Receiver answers a SET it already holds, by `jti`, as it answered the first delivery, and does not act on it again
7. **Session Extraction** → Session ID extracted from `X-Looking-Glass-Session` delivery header
8. **Action Execution** → After the response, ActionExecutor updates session-scoped state
9. **State Query** → Frontend fetches updated state with session header

## Specifications

- [RFC 8417 - Security Event Token (SET)](https://datatracker.ietf.org/doc/html/rfc8417)
- [OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
- [CAEP - Continuous Access Evaluation Profile](https://openid.net/specs/openid-caep-1_0.html)
- [RISC - Risk Incident Sharing and Coordination](https://openid.net/specs/openid-risc-1_0.html)

## License

Part of the ProtocolSoup project.
