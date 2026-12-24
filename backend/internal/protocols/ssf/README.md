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
| `/.well-known/ssf-configuration` | GET | SSF transmitter metadata (issuer insertion, SSF §7.2) |
| `/.well-known/oauth-protected-resource`, or the path of `SSF_RESOURCE` | GET | RFC 9728 metadata: the `aud`, issuer and scopes of Stream Management access tokens |
| `/ssf/jwks` | GET | Public keys for SET verification |

Local/demo `issuer` may be `http://` (SSF §7.1 wants `https`). Same lab TLS story as other ProtocolSoup services.

### Stream Management (SSF §8.1.1)

When `SSF_AS_JWKS_URI` is set, these endpoints require `Authorization: Bearer` with `ssf.read` or `ssf.manage`, or a Looking Glass session header. The Transmitter runs the RFC 9068 §4 checks (`typ` header `at+jwt`, `iss` equal to `SSF_AS_ISSUER`, which defaults to `SHOWCASE_BASE_URL` + `/oauth2`, `aud` containing `SSF_RESOURCE`, signature, expiry), then scope and revocation status (in-process MockIdP, or `SSF_AS_INTROSPECT_URI` on the split SSF image, where it authenticates as the resource server `ssf-transmitter` with `SSF_AS_INTROSPECT_CLIENT_SECRET`). Federation seeds confidential client `ssf-stream-client` for those scopes (`GET /oauth2/demo/clients`).

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/stream` | POST | Create a new stream (**201**; nested `delivery`; default method poll if omitted) |
| `/ssf/stream` | GET | List this Receiver's streams, or one stream with `?stream_id=` |
| `/ssf/stream` | PUT | Replace Receiver-Supplied properties (`stream_id` required) |
| `/ssf/stream` | PATCH | Update a stream (`stream_id` required) |
| `/ssf/stream` | DELETE | Delete a stream (`stream_id` query required; **204**) |

### Stream Status & Verification (SSF §8.1.4)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/status` | GET | Get stream status (`stream_id` required; `{stream_id, status}`) |
| `/ssf/status` | POST | Update stream status (enabled/paused/disabled) |
| `/ssf/verify` | POST | Trigger verification SET (`stream_id` required; `state` optional; **204**) |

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
`events_requested` and has not removed the subject. Looking Glass sessions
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
| `/ssf/stream` | PUT | Replace stream configuration (SSF §8.1.1.3) |
| `/ssf/receiver/push` | POST | Push delivery endpoint (RFC 8935; **202**) |
| `/ssf/poll/{stream_id}` | POST | Poll for pending events (RFC 8936; Transmitter-supplied URL) |

### Event History & Logs

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssf/events` | GET | Get event history |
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
├── storage.go          # SQLite persistence for streams, subjects, events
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
| `SSF_RECEIVER_TOKEN` | Bearer token for receiver push | (auto-generated) |

When running behind the gateway, set `SHOWCASE_BASE_URL` to the gateway URL so metadata uses the shared origin.

## Key Components

### Storage (`storage.go`)

SQLite-based persistence with session support:

```go
// Session-specific stream
stream, err := storage.GetSessionStream(ctx, sessionID, baseURL)

// Seed demo data for a session
storage.SeedSessionDemoData(ctx, sessionID, baseURL)

// Cleanup old sessions
storage.CleanupOldSessions(24 * time.Hour)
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

Validates and processes incoming SETs:

```go
// Process push delivery (session ID passed via X-Looking-Glass-Session header)
response, err := receiver.ProcessPushDelivery(ctx, setToken, sessionID)

// JTI replay detection per RFC 8935 §2 / RFC 8417 §2.2
// Duplicate SETs are rejected automatically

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
  "aud": ["https://protocolsoup.com/ssf/push"],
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
4. **SET Verification** → Receiver validates signature via JWKS
5. **Replay Detection** → Receiver checks JTI against seen-set to reject duplicates
6. **Session Extraction** → Session ID extracted from `X-Looking-Glass-Session` delivery header
7. **Action Execution** → ActionExecutor updates session-scoped state
8. **State Query** → Frontend fetches updated state with session header

## Specifications

- [RFC 8417 - Security Event Token (SET)](https://datatracker.ietf.org/doc/html/rfc8417)
- [OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
- [CAEP - Continuous Access Evaluation Profile](https://openid.net/specs/openid-caep-1_0.html)
- [RISC - Risk Incident Sharing and Coordination](https://openid.net/specs/openid-risc-1_0.html)

## License

Part of the ProtocolSoup project.
