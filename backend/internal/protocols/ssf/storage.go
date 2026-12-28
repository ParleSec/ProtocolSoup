package ssf

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite" // Pure Go SQLite driver
)

// Storage handles persistence for SSF streams, subjects, and events
type Storage struct {
	db *sql.DB
	// defaultStreamReceiver is the Receiver the default stream belongs to:
	// anonymousReceiverID until the plugin names the receiver's OAuth client.
	defaultStreamReceiver string

	// changed is closed, and replaced, each time a SET is stored for a stream
	// or a stream is updated or deleted. A long poll waits on it (RFC 8936
	// Section 2.5).
	changedMu sync.Mutex
	changed   chan struct{}
}

// Changed returns a channel that is closed the next time a SET is stored for
// a stream, or a stream is updated or deleted. A caller takes the channel
// before it reads what it waits for, so no change between the two is missed.
func (s *Storage) Changed() <-chan struct{} {
	s.changedMu.Lock()
	defer s.changedMu.Unlock()
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

func (s *Storage) notifyChanged() {
	s.changedMu.Lock()
	defer s.changedMu.Unlock()
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

// NewStorage creates a new SSF storage instance
func NewStorage(dataDir string) (*Storage, error) {
	// Ensure data directory exists
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %w", err)
	}

	dbPath := filepath.Join(dataDir, "ssf.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	storage := &Storage{db: db}
	if err := storage.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	return storage, nil
}

// Close closes the database connection
func (s *Storage) Close() error {
	return s.db.Close()
}

// initSchema creates the database tables
func (s *Storage) initSchema() error {
	schema := `
	-- Event Streams
	CREATE TABLE IF NOT EXISTS streams (
		id TEXT PRIMARY KEY,
		issuer TEXT NOT NULL,
		audience TEXT NOT NULL,
		events_supported TEXT NOT NULL,
		events_requested TEXT NOT NULL,
		delivery_method TEXT NOT NULL,
		delivery_endpoint TEXT,
		bearer_token TEXT,
		status TEXT NOT NULL DEFAULT 'enabled',
		receiver_id TEXT NOT NULL DEFAULT '',
		session_id TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		authorization_header TEXT NOT NULL DEFAULT '',
		last_verification_at DATETIME,
		last_activity_at INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	-- Subjects being tracked
	CREATE TABLE IF NOT EXISTS subjects (
		id TEXT PRIMARY KEY,
		stream_id TEXT NOT NULL,
		format TEXT NOT NULL,
		identifier TEXT NOT NULL,
		display_name TEXT,
		status TEXT NOT NULL DEFAULT 'active',
		active_sessions INTEGER DEFAULT 0,
		last_activity DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (stream_id) REFERENCES streams(id) ON DELETE CASCADE,
		UNIQUE(stream_id, format, identifier)
	);

	-- Security state tracking (persisted IdP actions)
	CREATE TABLE IF NOT EXISTS security_states (
		stream_id TEXT NOT NULL,
		identifier TEXT NOT NULL,
		sessions_active INTEGER NOT NULL,
		account_enabled INTEGER NOT NULL,
		password_reset_required INTEGER NOT NULL,
		tokens_valid INTEGER NOT NULL,
		last_modified DATETIME NOT NULL,
		modified_by TEXT NOT NULL,
		PRIMARY KEY (stream_id, identifier),
		FOREIGN KEY (stream_id) REFERENCES streams(id) ON DELETE CASCADE
	);

	-- SETs held for delivery. A row is deleted when the delivery of its SET
	-- is settled.
	CREATE TABLE IF NOT EXISTS events (
		id TEXT PRIMARY KEY,
		stream_id TEXT NOT NULL,
		subject_id TEXT,
		event_type TEXT NOT NULL,
		event_data TEXT NOT NULL,
		set_token TEXT,
		session_id TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (stream_id) REFERENCES streams(id) ON DELETE CASCADE,
		FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE SET NULL
	);

	-- SSF §8.1.3 subject membership. default_subjects ALL: excluded=1 means do not transmit.
	CREATE TABLE IF NOT EXISTS stream_subject_membership (
		id TEXT PRIMARY KEY,
		stream_id TEXT NOT NULL,
		subject_json TEXT NOT NULL,
		excluded INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (stream_id) REFERENCES streams(id) ON DELETE CASCADE
	);

	-- The SETs the built-in receiver has accepted. A SET is stored before the
	-- receiver answers for it, and acted_at is set once the receiver has
	-- acted on it. A row is kept while the Transmitter publishes the key that
	-- signed the SET (kid).
	CREATE TABLE IF NOT EXISTS receiver_sets (
		jti TEXT PRIMARY KEY,
		kid TEXT NOT NULL,
		set_token TEXT NOT NULL,
		session_id TEXT NOT NULL DEFAULT '',
		delivery_method TEXT NOT NULL,
		received_at INTEGER NOT NULL,
		acted_at INTEGER
	);

	-- Indexes
	CREATE INDEX IF NOT EXISTS idx_receiver_sets_kid ON receiver_sets(kid);
	CREATE INDEX IF NOT EXISTS idx_events_stream ON events(stream_id);
	CREATE INDEX IF NOT EXISTS idx_events_status ON events(status);
	CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
	CREATE INDEX IF NOT EXISTS idx_subjects_stream ON subjects(stream_id);
	CREATE INDEX IF NOT EXISTS idx_security_states_stream ON security_states(stream_id);
	CREATE INDEX IF NOT EXISTS idx_security_states_identifier ON security_states(identifier);
	`

	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	// Migration: add session_id column to events if it doesn't already exist (for pre-existing DBs)
	_, _ = s.db.Exec(`ALTER TABLE events ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN receiver_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN description TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN authorization_header TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN last_verification_at DATETIME`)
	_, _ = s.db.Exec(`ALTER TABLE streams ADD COLUMN last_activity_at INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_streams_receiver ON streams(receiver_id)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_streams_session ON streams(session_id)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_stream_subject_membership_stream ON stream_subject_membership(stream_id)`)
	_, _ = s.db.Exec(`ALTER TABLE security_states ADD COLUMN device_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE security_states ADD COLUMN device_compliance TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE security_states ADD COLUMN access_restricted INTEGER NOT NULL DEFAULT 0`)

	// A database written before the Transmitter stopped keeping a SET past
	// the end of its delivery still has the settled SETs, a row for each push
	// attempt and the two times a SET was settled at. Nothing reads them.
	if _, err := s.db.Exec(`DELETE FROM events WHERE status NOT IN (?, ?)`, EventStatusPending, EventStatusDelivering); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DROP TABLE IF EXISTS delivery_attempts`); err != nil {
		return err
	}
	_, _ = s.db.Exec(`ALTER TABLE events DROP COLUMN delivered_at`)
	_, _ = s.db.Exec(`ALTER TABLE events DROP COLUMN acknowledged_at`)

	// A stream stored before the Transmitter recorded Receiver activity has
	// none on record. Its inactivity timeout starts now, not at a time the
	// Transmitter never observed.
	if _, err := s.db.Exec(`UPDATE streams SET last_activity_at = ? WHERE last_activity_at = 0`, time.Now().Unix()); err != nil {
		return err
	}

	return nil
}

// StreamInactivityTimeout is the inactivity_timeout of every stream a Receiver
// creates. OpenID SSF 1.0 Section 8.1.1: "The refreshable inactivity timeout
// of the stream in seconds. After the timeout duration passes with no eligible
// activity from the Receiver, as defined below, the Transmitter MAY either
// pause, disable, or delete the stream." This Transmitter deletes the stream,
// and the SETs it still holds for that stream go with it (RFC 8936 Section 2:
// "Transmitters may also discard undelivered SETs under deployment-specific
// conditions, such as if they have not been polled for over too long a period
// of time or if an excessive amount of storage is needed to retain them.").
const StreamInactivityTimeout = 24 * time.Hour

// MinVerificationInterval is the min_verification_interval of every stream.
// OpenID SSF 1.0 Section 8.1.1: "An integer indicating the minimum amount of
// time in seconds that must pass in between verification requests. If an Event
// Receiver submits verification requests more frequently than this, the Event
// Transmitter MAY respond with a 429 status code. An Event Transmitter SHOULD
// NOT respond with a 429 status code if an Event Receiver is not exceeding this
// frequency." It is one setting of the Transmitter, so every stream
// configuration states it and the Verification Endpoint enforces that value.
const MinVerificationInterval = 10 * time.Second

// defaultStreamID names the stream the Transmitter configures for its own
// built-in Receiver. No Receiver created it, so there is no Receiver activity
// to time: it carries no inactivity_timeout and is not deleted for inactivity.
const defaultStreamID = "default"

// Stream represents an SSF event stream configuration.
// Wire JSON follows OpenID SSF 1.0 Final §8.1.1 (nested delivery, distinct
// events_supported / events_delivered). Internal fields stay unexported-on-wire.
type Stream struct {
	ID                  string
	Issuer              string
	Audience            []string
	EventsSupported     []string
	EventsRequested     []string
	DeliveryMethod      string
	DeliveryEndpoint    string
	BearerToken         string
	AuthorizationHeader string
	Status              string
	ReceiverID          string
	SessionID           string
	Description         string
	LastVerificationAt  *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// StreamDelivery is the SSF §8.1.1 nested delivery object.
type StreamDelivery struct {
	Method              string `json:"method"`
	EndpointURL         string `json:"endpoint_url,omitempty"`
	AuthorizationHeader string `json:"authorization_header,omitempty"`
}

// streamWire holds the members of a Stream Configuration (OpenID SSF 1.0
// Section 8.1.1). A stream's status is not one of them: it is read and
// updated at the status_endpoint (Section 8.1.2).
type streamWire struct {
	StreamID                string         `json:"stream_id"`
	Iss                     string         `json:"iss"`
	Aud                     []string       `json:"aud"`
	EventsSupported         []string       `json:"events_supported"`
	EventsRequested         []string       `json:"events_requested"`
	EventsDelivered         []string       `json:"events_delivered"`
	Delivery                StreamDelivery `json:"delivery"`
	Description             string         `json:"description,omitempty"`
	MinVerificationInterval int            `json:"min_verification_interval,omitempty"`
	InactivityTimeout       int            `json:"inactivity_timeout,omitempty"`
}

// inactivityTimeoutSeconds is the stream's inactivity_timeout member, in
// seconds, or 0 for the stream that has none.
func (s Stream) inactivityTimeoutSeconds() int {
	if s.ID == defaultStreamID {
		return 0
	}
	return int(StreamInactivityTimeout / time.Second)
}

func eventsDelivered(supported, requested []string) []string {
	allowed := make(map[string]struct{}, len(supported))
	for _, uri := range supported {
		allowed[uri] = struct{}{}
	}
	out := make([]string, 0, len(requested))
	for _, uri := range requested {
		if _, ok := allowed[uri]; ok {
			out = append(out, uri)
		}
	}
	return out
}

func (s Stream) MarshalJSON() ([]byte, error) {
	return json.Marshal(streamWire{
		StreamID:        s.ID,
		Iss:             s.Issuer,
		Aud:             s.Audience,
		EventsSupported: s.EventsSupported,
		EventsRequested: s.EventsRequested,
		EventsDelivered: eventsDelivered(s.EventsSupported, s.EventsRequested),
		Delivery: StreamDelivery{
			Method:              s.DeliveryMethod,
			EndpointURL:         s.DeliveryEndpoint,
			AuthorizationHeader: s.AuthorizationHeader,
		},
		Description:             s.Description,
		MinVerificationInterval: int(MinVerificationInterval / time.Second),
		InactivityTimeout:       s.inactivityTimeoutSeconds(),
	})
}

func (s *Stream) UnmarshalJSON(data []byte) error {
	var wire streamWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	s.ID = wire.StreamID
	s.Issuer = wire.Iss
	s.Audience = wire.Aud
	s.EventsSupported = wire.EventsSupported
	s.EventsRequested = wire.EventsRequested
	s.DeliveryMethod = wire.Delivery.Method
	s.DeliveryEndpoint = wire.Delivery.EndpointURL
	s.AuthorizationHeader = wire.Delivery.AuthorizationHeader
	s.Description = wire.Description
	return nil
}

// Delivery method constants per RFC 8935/8936
const (
	DeliveryMethodPush = "urn:ietf:rfc:8935"
	DeliveryMethodPoll = "urn:ietf:rfc:8936"
)

// Stream status constants
const (
	StreamStatusEnabled  = "enabled"
	StreamStatusPaused   = "paused"
	StreamStatusDisabled = "disabled"
)

// CreateStream creates a new event stream
func (s *Storage) CreateStream(ctx context.Context, stream Stream) error {
	audience, _ := json.Marshal(stream.Audience)
	supported, _ := json.Marshal(stream.EventsSupported)
	requested, _ := json.Marshal(stream.EventsRequested)

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO streams (id, issuer, audience, events_supported, events_requested,
			delivery_method, delivery_endpoint, bearer_token, status,
			receiver_id, session_id, description, authorization_header, last_activity_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		stream.ID, stream.Issuer, string(audience), string(supported), string(requested),
		stream.DeliveryMethod, stream.DeliveryEndpoint, stream.BearerToken, stream.Status,
		stream.ReceiverID, stream.SessionID, stream.Description, stream.AuthorizationHeader,
		time.Now().Unix())
	return err
}

const streamSelectCols = `id, issuer, audience, events_supported, events_requested,
	delivery_method, delivery_endpoint, COALESCE(bearer_token, ''), status, created_at, updated_at,
	COALESCE(receiver_id, ''), COALESCE(session_id, ''), COALESCE(description, ''),
	COALESCE(authorization_header, ''), last_verification_at`

func scanStream(scanner interface {
	Scan(dest ...any) error
}) (*Stream, error) {
	var stream Stream
	var audience, supported, requested string
	var lastVerify sql.NullTime
	err := scanner.Scan(&stream.ID, &stream.Issuer, &audience, &supported, &requested,
		&stream.DeliveryMethod, &stream.DeliveryEndpoint, &stream.BearerToken, &stream.Status,
		&stream.CreatedAt, &stream.UpdatedAt,
		&stream.ReceiverID, &stream.SessionID, &stream.Description, &stream.AuthorizationHeader,
		&lastVerify)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(audience), &stream.Audience)
	_ = json.Unmarshal([]byte(supported), &stream.EventsSupported)
	_ = json.Unmarshal([]byte(requested), &stream.EventsRequested)
	if lastVerify.Valid {
		stream.LastVerificationAt = &lastVerify.Time
	}
	return &stream, nil
}

// GetStream retrieves a stream by ID.
func (s *Storage) GetStream(ctx context.Context, streamID string) (*Stream, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+streamSelectCols+` FROM streams WHERE id = ?`, streamID)
	return scanStream(row)
}

// GetStreamByID is the spec-facing lookup ([SSF] §8.1.1).
func (s *Storage) GetStreamByID(ctx context.Context, streamID string) (*Stream, error) {
	return s.GetStream(ctx, streamID)
}

func (s *Storage) listStreams(ctx context.Context, where string, args ...any) ([]Stream, error) {
	query := `SELECT ` + streamSelectCols + ` FROM streams`
	if where != "" {
		query += " WHERE " + where
	}
	query += " ORDER BY created_at ASC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	streams := []Stream{}
	for rows.Next() {
		stream, err := scanStream(rows)
		if err != nil {
			return nil, err
		}
		streams = append(streams, *stream)
	}
	return streams, rows.Err()
}

// ListStreams returns every stored stream. Prefer ListStreamsForReceiver on spec endpoints.
func (s *Storage) ListStreams(ctx context.Context) ([]Stream, error) {
	return s.listStreams(ctx, "")
}

// ListStreamsForReceiver returns streams owned by receiverID ([SSF] §8.1.1.2).
func (s *Storage) ListStreamsForReceiver(ctx context.Context, receiverID string) ([]Stream, error) {
	return s.listStreams(ctx, "receiver_id = ?", receiverID)
}

// ListStreamsForSession returns streams tagged with a Looking Glass session.
func (s *Storage) ListStreamsForSession(ctx context.Context, sessionID string) ([]Stream, error) {
	return s.listStreams(ctx, "session_id = ?", sessionID)
}

// GetDefaultStream gets or creates a default stream for the sandbox
func (s *Storage) GetDefaultStream(ctx context.Context, issuer string) (*Stream, error) {
	owner := s.defaultStreamReceiver
	if owner == "" {
		owner = anonymousReceiverID
	}
	stream, err := s.GetStream(ctx, defaultStreamID)
	if err == nil {
		// A stream kept from a run under another Stream Management
		// configuration is given to the Receiver that can read it now.
		if stream.ReceiverID != owner {
			stream.ReceiverID = owner
			if err := s.UpdateStream(ctx, *stream); err != nil {
				return nil, err
			}
		}
		return stream, nil
	}

	// Create default stream
	defaultStream := Stream{
		ID:               defaultStreamID,
		Issuer:           issuer,
		Audience:         []string{builtInReceiverAudience(issuer)},
		EventsSupported:  GetSupportedEventURIs(),
		EventsRequested:  GetSupportedEventURIs(),
		DeliveryMethod:   DeliveryMethodPush,
		DeliveryEndpoint: issuer + "/ssf/push",
		Status:           StreamStatusEnabled,
		ReceiverID:       owner,
	}

	if err := s.CreateStream(ctx, defaultStream); err != nil {
		return nil, err
	}

	return &defaultStream, nil
}

// UpdateStream updates a stream configuration
func (s *Storage) UpdateStream(ctx context.Context, stream Stream) error {
	audience, _ := json.Marshal(stream.Audience)
	supported, _ := json.Marshal(stream.EventsSupported)
	requested, _ := json.Marshal(stream.EventsRequested)

	_, err := s.db.ExecContext(ctx, `
		UPDATE streams SET 
			audience = ?, events_supported = ?, events_requested = ?,
			delivery_method = ?, delivery_endpoint = ?, bearer_token = ?, status = ?,
			receiver_id = ?, session_id = ?, description = ?, authorization_header = ?,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`,
		string(audience), string(supported), string(requested),
		stream.DeliveryMethod, stream.DeliveryEndpoint, stream.BearerToken, stream.Status,
		stream.ReceiverID, stream.SessionID, stream.Description, stream.AuthorizationHeader,
		stream.ID)
	if err == nil {
		s.notifyChanged()
	}
	return err
}

// RecordVerification stamps last_verification_at for min_verification_interval.
func (s *Storage) RecordVerification(ctx context.Context, streamID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE streams SET last_verification_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		at, streamID)
	return err
}

// DeleteStream removes a stream
func (s *Storage) DeleteStream(ctx context.Context, streamID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM streams WHERE id = ?", streamID)
	if err == nil {
		s.notifyChanged()
	}
	return err
}

// RecordReceiverActivity restarts the inactivity timeout of a stream. OpenID
// SSF 1.0 Section 8.1.1: "If the Transmitter observes any of these activities
// from the Receiver, it MUST restart the inactivity timeout counter."
func (s *Storage) RecordReceiverActivity(ctx context.Context, streamID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE streams SET last_activity_at = ? WHERE id = ?", at.Unix(), streamID)
	return err
}

// RecordReceiverActivityOnAllStreams restarts the inactivity timeout of every
// stream of a Receiver, for a request that reads all of them.
func (s *Storage) RecordReceiverActivityOnAllStreams(ctx context.Context, receiverID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE streams SET last_activity_at = ? WHERE receiver_id = ?", at.Unix(), receiverID)
	return err
}

// DeleteInactiveStreams deletes the streams whose inactivity timeout has
// passed at now, and returns them. The subjects, the state and the SETs held
// for a stream are deleted with it.
func (s *Storage) DeleteInactiveStreams(ctx context.Context, now time.Time) ([]Stream, error) {
	rows, err := s.db.QueryContext(ctx, `
		DELETE FROM streams
		WHERE id != ? AND last_activity_at < ?
		RETURNING `+streamSelectCols,
		defaultStreamID, now.Add(-StreamInactivityTimeout).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	deleted := []Stream{}
	for rows.Next() {
		stream, err := scanStream(rows)
		if err != nil {
			return nil, err
		}
		deleted = append(deleted, *stream)
	}
	return deleted, rows.Err()
}

// Subject represents a tracked subject (user)
type Subject struct {
	ID             string     `json:"id"`
	StreamID       string     `json:"stream_id"`
	Format         string     `json:"format"`
	Identifier     string     `json:"identifier"`
	DisplayName    string     `json:"display_name"`
	Status         string     `json:"status"`
	ActiveSessions int        `json:"active_sessions"`
	LastActivity   *time.Time `json:"last_activity"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Subject status constants
const (
	SubjectStatusActive   = "active"
	SubjectStatusDisabled = "disabled"
	SubjectStatusPurged   = "purged"
	SubjectStatusAtRisk   = "at_risk"
)

// AddSubject adds a subject to a stream
func (s *Storage) AddSubject(ctx context.Context, subject Subject) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO subjects (id, stream_id, format, identifier, display_name, status, active_sessions)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		subject.ID, subject.StreamID, subject.Format, subject.Identifier,
		subject.DisplayName, subject.Status, subject.ActiveSessions)
	return err
}

// GetSubject retrieves a subject by ID
func (s *Storage) GetSubject(ctx context.Context, subjectID string) (*Subject, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, stream_id, format, identifier, display_name, status, 
			active_sessions, last_activity, created_at
		FROM subjects WHERE id = ?`, subjectID)

	var subject Subject
	var lastActivity sql.NullTime
	err := row.Scan(&subject.ID, &subject.StreamID, &subject.Format, &subject.Identifier,
		&subject.DisplayName, &subject.Status, &subject.ActiveSessions,
		&lastActivity, &subject.CreatedAt)
	if err != nil {
		return nil, err
	}

	if lastActivity.Valid {
		subject.LastActivity = &lastActivity.Time
	}

	return &subject, nil
}

// GetSubjectByIdentifier finds a subject by format and identifier
func (s *Storage) GetSubjectByIdentifier(ctx context.Context, streamID, format, identifier string) (*Subject, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, stream_id, format, identifier, display_name, status, 
			active_sessions, last_activity, created_at
		FROM subjects WHERE stream_id = ? AND format = ? AND identifier = ?`,
		streamID, format, identifier)

	var subject Subject
	var lastActivity sql.NullTime
	err := row.Scan(&subject.ID, &subject.StreamID, &subject.Format, &subject.Identifier,
		&subject.DisplayName, &subject.Status, &subject.ActiveSessions,
		&lastActivity, &subject.CreatedAt)
	if err != nil {
		return nil, err
	}

	if lastActivity.Valid {
		subject.LastActivity = &lastActivity.Time
	}

	return &subject, nil
}

// ListSubjects returns all subjects in a stream
func (s *Storage) ListSubjects(ctx context.Context, streamID string) ([]Subject, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, stream_id, format, identifier, display_name, status, 
			active_sessions, last_activity, created_at
		FROM subjects WHERE stream_id = ? ORDER BY created_at DESC`, streamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var subjects []Subject
	for rows.Next() {
		var subject Subject
		var lastActivity sql.NullTime
		err := rows.Scan(&subject.ID, &subject.StreamID, &subject.Format, &subject.Identifier,
			&subject.DisplayName, &subject.Status, &subject.ActiveSessions,
			&lastActivity, &subject.CreatedAt)
		if err != nil {
			return nil, err
		}
		if lastActivity.Valid {
			subject.LastActivity = &lastActivity.Time
		}
		subjects = append(subjects, subject)
	}

	return subjects, nil
}

// UpdateSubject updates a subject
func (s *Storage) UpdateSubject(ctx context.Context, subject Subject) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE subjects SET 
			display_name = ?, status = ?, active_sessions = ?, last_activity = ?
		WHERE id = ?`,
		subject.DisplayName, subject.Status, subject.ActiveSessions,
		subject.LastActivity, subject.ID)
	return err
}

// DeleteSubject removes a subject
func (s *Storage) DeleteSubject(ctx context.Context, subjectID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM subjects WHERE id = ?", subjectID)
	return err
}

// UpsertSecurityState creates or updates a persisted security state
func (s *Storage) UpsertSecurityState(ctx context.Context, streamID string, state UserSecurityState) error {
	lastModified := state.LastModified
	if lastModified.IsZero() {
		lastModified = time.Now()
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO security_states (
			stream_id, identifier, sessions_active, account_enabled, password_reset_required,
			tokens_valid, last_modified, modified_by, device_id, device_compliance, access_restricted
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(stream_id, identifier) DO UPDATE SET
			sessions_active = excluded.sessions_active,
			account_enabled = excluded.account_enabled,
			password_reset_required = excluded.password_reset_required,
			tokens_valid = excluded.tokens_valid,
			last_modified = excluded.last_modified,
			modified_by = excluded.modified_by,
			device_id = excluded.device_id,
			device_compliance = excluded.device_compliance,
			access_restricted = excluded.access_restricted
	`,
		streamID,
		state.Email,
		state.SessionsActive,
		boolToInt(state.AccountEnabled),
		boolToInt(state.PasswordResetRequired),
		boolToInt(state.TokensValid),
		lastModified,
		state.ModifiedBy,
		state.DeviceID,
		state.DeviceCompliance,
		boolToInt(state.AccessRestricted),
	)
	return err
}

// GetSecurityState retrieves a persisted security state by stream and identifier
func (s *Storage) GetSecurityState(ctx context.Context, streamID, identifier string) (*UserSecurityState, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT identifier, sessions_active, account_enabled, password_reset_required,
			tokens_valid, last_modified, modified_by, device_id, device_compliance, access_restricted
		FROM security_states
		WHERE stream_id = ? AND identifier = ?`, streamID, identifier)

	var state UserSecurityState
	var accountEnabled, passwordResetRequired, tokensValid, accessRestricted int
	if err := row.Scan(
		&state.Email,
		&state.SessionsActive,
		&accountEnabled,
		&passwordResetRequired,
		&tokensValid,
		&state.LastModified,
		&state.ModifiedBy,
		&state.DeviceID,
		&state.DeviceCompliance,
		&accessRestricted,
	); err != nil {
		return nil, err
	}

	state.AccountEnabled = intToBool(accountEnabled)
	state.PasswordResetRequired = intToBool(passwordResetRequired)
	state.TokensValid = intToBool(tokensValid)
	state.AccessRestricted = intToBool(accessRestricted)

	return &state, nil
}

// ListSecurityStates returns all security states for a stream
func (s *Storage) ListSecurityStates(ctx context.Context, streamID string) (map[string]*UserSecurityState, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT identifier, sessions_active, account_enabled, password_reset_required,
			tokens_valid, last_modified, modified_by, device_id, device_compliance, access_restricted
		FROM security_states
		WHERE stream_id = ?
		ORDER BY identifier ASC`, streamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	states := make(map[string]*UserSecurityState)
	for rows.Next() {
		var state UserSecurityState
		var accountEnabled, passwordResetRequired, tokensValid, accessRestricted int
		if err := rows.Scan(
			&state.Email,
			&state.SessionsActive,
			&accountEnabled,
			&passwordResetRequired,
			&tokensValid,
			&state.LastModified,
			&state.ModifiedBy,
			&state.DeviceID,
			&state.DeviceCompliance,
			&accessRestricted,
		); err != nil {
			return nil, err
		}
		state.AccountEnabled = intToBool(accountEnabled)
		state.PasswordResetRequired = intToBool(passwordResetRequired)
		state.TokensValid = intToBool(tokensValid)
		state.AccessRestricted = intToBool(accessRestricted)
		states[state.Email] = &state
	}

	return states, nil
}

// DeleteSecurityState removes a persisted security state
func (s *Storage) DeleteSecurityState(ctx context.Context, streamID, identifier string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM security_states WHERE stream_id = ? AND identifier = ?`,
		streamID, identifier)
	return err
}

// StoredEvent is a SET the Transmitter holds for delivery over a stream. The
// Transmitter keeps it until its delivery is settled and no longer. RFC 8936
// Section 2: "After successful (acknowledged) SET delivery, SET Transmitters
// are not required to retain or record SETs for retransmission. Once a SET is
// acknowledged, the SET Recipient SHALL be responsible for retention, if
// needed." RFC 8935 Section 2: "The SET Recipient MUST NOT expect or depend on
// a SET Transmitter to retransmit a SET or otherwise make a SET available to
// the SET Recipient once the SET Recipient acknowledges that it was received
// successfully."
type StoredEvent struct {
	ID        string    `json:"id"`
	StreamID  string    `json:"stream_id"`
	SubjectID *string   `json:"subject_id"`
	EventType string    `json:"event_type"`
	EventData string    `json:"event_data"`
	SETToken  string    `json:"set_token"`
	SessionID string    `json:"session_id,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// The status of a held SET.
const (
	// EventStatusPending marks a SET waiting to be pushed or polled for.
	EventStatusPending = "pending"
	// EventStatusDelivering marks a SET the Transmitter is pushing.
	EventStatusDelivering = "delivering"
)

// eventSelectCols is the column list scanEvents reads.
const eventSelectCols = `id, stream_id, subject_id, event_type, event_data, set_token, session_id, status, created_at`

// StoreEvent stores an event for delivery
func (s *Storage) StoreEvent(ctx context.Context, event StoredEvent) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO events (id, stream_id, subject_id, event_type, event_data, set_token, session_id, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.StreamID, event.SubjectID, event.EventType,
		event.EventData, event.SETToken, event.SessionID, event.Status)
	if err == nil {
		s.notifyChanged()
	}
	return err
}

// GetPendingEvents retrieves the SETs held for a stream, oldest first.
func (s *Storage) GetPendingEvents(ctx context.Context, streamID string, limit int) ([]StoredEvent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+eventSelectCols+`
		FROM events
		WHERE stream_id = ?
		ORDER BY created_at ASC, rowid ASC
		LIMIT ?`, streamID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

// GetEvents retrieves the SETs held for a stream, newest first, optionally
// only those in one status.
func (s *Storage) GetEvents(ctx context.Context, streamID string, status string, limit int) ([]StoredEvent, error) {
	var rows *sql.Rows
	var err error

	if status != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT `+eventSelectCols+`
			FROM events
			WHERE stream_id = ? AND status = ?
			ORDER BY created_at DESC, rowid DESC
			LIMIT ?`, streamID, status, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT `+eventSelectCols+`
			FROM events
			WHERE stream_id = ?
			ORDER BY created_at DESC, rowid DESC
			LIMIT ?`, streamID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

// UpdateEventStatus updates the status of a held SET
func (s *Storage) UpdateEventStatus(ctx context.Context, eventID, status string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE events SET status = ? WHERE id = ?", status, eventID)
	return err
}

// DeleteEvents stops holding the named SETs of a stream and returns the ones
// it held. A name that is not a SET held for that stream is ignored.
func (s *Storage) DeleteEvents(ctx context.Context, streamID string, eventIDs []string) ([]StoredEvent, error) {
	var deleted []StoredEvent
	for _, eventID := range eventIDs {
		events, err := s.deleteEvent(ctx, streamID, eventID)
		if err != nil {
			return deleted, err
		}
		deleted = append(deleted, events...)
	}
	return deleted, nil
}

func (s *Storage) deleteEvent(ctx context.Context, streamID, eventID string) ([]StoredEvent, error) {
	rows, err := s.db.QueryContext(ctx, `
		DELETE FROM events
		WHERE stream_id = ? AND id = ?
		RETURNING `+eventSelectCols, streamID, eventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

// DeleteHeldEvents stops holding every SET of a stream and returns them.
func (s *Storage) DeleteHeldEvents(ctx context.Context, streamID string) ([]StoredEvent, error) {
	rows, err := s.db.QueryContext(ctx, `
		DELETE FROM events
		WHERE stream_id = ?
		RETURNING `+eventSelectCols, streamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]StoredEvent, error) {
	var events []StoredEvent
	for rows.Next() {
		var event StoredEvent
		var subjectID sql.NullString
		err := rows.Scan(&event.ID, &event.StreamID, &subjectID, &event.EventType,
			&event.EventData, &event.SETToken, &event.SessionID, &event.Status, &event.CreatedAt)
		if err != nil {
			return nil, err
		}
		if subjectID.Valid {
			event.SubjectID = &subjectID.String
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// SeedDemoData adds initial demo subjects
func (s *Storage) SeedDemoData(ctx context.Context, baseURL string) error {
	stream, err := s.GetDefaultStream(ctx, baseURL)
	if err != nil {
		return err
	}

	// Check if we already have subjects
	subjects, err := s.ListSubjects(ctx, stream.ID)
	if err != nil {
		return err
	}
	if len(subjects) > 0 {
		return nil // Already seeded
	}

	// Add demo subjects
	demoSubjects := []Subject{
		{
			ID:             "subject-alice",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "alice@example.com",
			DisplayName:    "Alice Johnson",
			Status:         SubjectStatusActive,
			ActiveSessions: 3,
		},
		{
			ID:             "subject-bob",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "bob@example.com",
			DisplayName:    "Bob Smith",
			Status:         SubjectStatusActive,
			ActiveSessions: 1,
		},
		{
			ID:             "subject-charlie",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "charlie@example.com",
			DisplayName:    "Charlie Brown",
			Status:         SubjectStatusActive,
			ActiveSessions: 2,
		},
	}

	for _, subject := range demoSubjects {
		if err := s.AddSubject(ctx, subject); err != nil {
			// Ignore duplicate errors
			continue
		}
	}

	return nil
}

// GetSessionStream gets or creates a stream for a Looking Glass session.
// deliveryEndpoint and bearerToken configure push delivery to the standalone receiver.
func (s *Storage) GetSessionStream(ctx context.Context, sessionID, issuer, deliveryEndpoint, bearerToken string) (*Stream, error) {
	existing, err := s.ListStreamsForSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return &existing[0], nil
	}

	sessionStream := Stream{
		ID:               generateStreamID(),
		Issuer:           issuer,
		Audience:         []string{builtInReceiverAudience(issuer)},
		EventsSupported:  GetSupportedEventURIs(),
		EventsRequested:  GetSupportedEventURIs(),
		DeliveryMethod:   DeliveryMethodPush,
		DeliveryEndpoint: deliveryEndpoint,
		BearerToken:      bearerToken,
		Status:           StreamStatusEnabled,
		ReceiverID:       "session:" + sessionID,
		SessionID:        sessionID,
	}

	if err := s.CreateStream(ctx, sessionStream); err != nil {
		return nil, err
	}

	return &sessionStream, nil
}

// SeedSessionDemoData seeds demo subjects for a specific session
func (s *Storage) SeedSessionDemoData(ctx context.Context, sessionID, baseURL, deliveryEndpoint, bearerToken string) error {
	stream, err := s.GetSessionStream(ctx, sessionID, baseURL, deliveryEndpoint, bearerToken)
	if err != nil {
		return err
	}

	// Check if we already have subjects
	subjects, err := s.ListSubjects(ctx, stream.ID)
	if err != nil {
		return err
	}
	if len(subjects) > 0 {
		return nil // Already seeded
	}

	// Add demo subjects with session-specific IDs
	demoSubjects := []Subject{
		{
			ID:             sessionID + "-alice",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "alice@example.com",
			DisplayName:    "Alice Johnson",
			Status:         SubjectStatusActive,
			ActiveSessions: 3,
		},
		{
			ID:             sessionID + "-bob",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "bob@example.com",
			DisplayName:    "Bob Smith",
			Status:         SubjectStatusActive,
			ActiveSessions: 1,
		},
		{
			ID:             sessionID + "-charlie",
			StreamID:       stream.ID,
			Format:         SubjectFormatEmail,
			Identifier:     "charlie@example.com",
			DisplayName:    "Charlie Brown",
			Status:         SubjectStatusActive,
			ActiveSessions: 2,
		},
	}

	for _, subject := range demoSubjects {
		if err := s.AddSubject(ctx, subject); err != nil {
			continue
		}
	}

	return nil
}

type streamSubjectMembership struct {
	RawJSON  string
	Claim    subjectClaim
	Excluded bool
}

func (s *Storage) listSubjectMembership(ctx context.Context, streamID string) ([]streamSubjectMembership, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT subject_json, excluded FROM stream_subject_membership WHERE stream_id = ?`, streamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []streamSubjectMembership
	for rows.Next() {
		var raw string
		var excluded int
		if err := rows.Scan(&raw, &excluded); err != nil {
			return nil, err
		}
		claim, err := parseSubjectClaim([]byte(raw))
		if err != nil {
			return nil, err
		}
		out = append(out, streamSubjectMembership{RawJSON: raw, Claim: claim, Excluded: excluded != 0})
	}
	return out, rows.Err()
}

func (s *Storage) SubjectIsTransmittable(ctx context.Context, streamID string, claim subjectClaim) (bool, error) {
	members, err := s.listSubjectMembership(ctx, streamID)
	if err != nil {
		return false, err
	}
	for _, member := range members {
		if member.Excluded && subjectsMatch(member.Claim, claim) {
			return false, nil
		}
	}
	return true, nil
}

func (s *Storage) AddStreamSubject(ctx context.Context, streamID string, claim subjectClaim) error {
	members, err := s.listSubjectMembership(ctx, streamID)
	if err != nil {
		return err
	}
	for _, member := range members {
		if subjectsMatch(member.Claim, claim) && member.Excluded {
			_, err := s.db.ExecContext(ctx, `
				DELETE FROM stream_subject_membership
				WHERE stream_id = ? AND excluded = 1 AND subject_json = ?`,
				streamID, member.RawJSON)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// ReceivedSET is a SET the built-in receiver has validated and stored.
type ReceivedSET struct {
	JTI            string
	KeyID          string
	Token          string
	SessionID      string
	DeliveryMethod string
	ReceivedAt     time.Time
}

// PersistReceivedSET stores a SET the built-in receiver has validated. When
// the receiver already holds a SET with this jti, that SET is left as it is:
// repeated is true and firstReceivedAt is when it was stored.
func (s *Storage) PersistReceivedSET(ctx context.Context, set ReceivedSET) (firstReceivedAt time.Time, repeated bool, err error) {
	result, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO receiver_sets (jti, kid, set_token, session_id, delivery_method, received_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, set.JTI, set.KeyID, set.Token, set.SessionID, set.DeliveryMethod, set.ReceivedAt.Unix())
	if err != nil {
		return time.Time{}, false, err
	}
	stored, err := result.RowsAffected()
	if err != nil {
		return time.Time{}, false, err
	}
	if stored == 1 {
		return set.ReceivedAt, false, nil
	}
	var at int64
	if err := s.db.QueryRowContext(ctx, `SELECT received_at FROM receiver_sets WHERE jti = ?`, set.JTI).Scan(&at); err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(at, 0), true, nil
}

// MarkReceivedSETActedOn records that the built-in receiver has acted on the
// SET with this jti.
func (s *Storage) MarkReceivedSETActedOn(ctx context.Context, jti string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE receiver_sets SET acted_at = ? WHERE jti = ?`, at.Unix(), jti)
	return err
}

// ReceivedSETsNotActedOn returns the SETs the built-in receiver has stored
// and has not acted on, oldest first.
func (s *Storage) ReceivedSETsNotActedOn(ctx context.Context) ([]ReceivedSET, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT jti, kid, set_token, session_id, delivery_method, received_at
		FROM receiver_sets WHERE acted_at IS NULL ORDER BY received_at, jti
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sets []ReceivedSET
	for rows.Next() {
		var set ReceivedSET
		var at int64
		if err := rows.Scan(&set.JTI, &set.KeyID, &set.Token, &set.SessionID, &set.DeliveryMethod, &at); err != nil {
			return nil, err
		}
		set.ReceivedAt = time.Unix(at, 0)
		sets = append(sets, set)
	}
	return sets, rows.Err()
}

// ForgetReceivedSETsSignedByOtherKeys deletes every SET the built-in receiver
// has acted on that was signed by a key that is not one of kids, and returns
// how many it deleted. A SET the receiver has yet to act on is kept.
func (s *Storage) ForgetReceivedSETsSignedByOtherKeys(ctx context.Context, kids []string) (int64, error) {
	query := `DELETE FROM receiver_sets WHERE acted_at IS NOT NULL`
	args := make([]any, 0, len(kids))
	if len(kids) > 0 {
		query += ` AND kid NOT IN (?` + strings.Repeat(`, ?`, len(kids)-1) + `)`
		for _, kid := range kids {
			args = append(args, kid)
		}
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Storage) RemoveStreamSubject(ctx context.Context, streamID string, claim subjectClaim) error {
	members, err := s.listSubjectMembership(ctx, streamID)
	if err != nil {
		return err
	}
	for _, member := range members {
		if subjectsMatch(member.Claim, claim) {
			_, err := s.db.ExecContext(ctx, `
				UPDATE stream_subject_membership SET excluded = 1
				WHERE stream_id = ? AND subject_json = ?`,
				streamID, member.RawJSON)
			return err
		}
	}
	body, err := json.Marshal(claim)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO stream_subject_membership (id, stream_id, subject_json, excluded)
		VALUES (?, ?, ?, 1)`, uuid.NewString(), streamID, string(body))
	return err
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func intToBool(value int) bool {
	return value != 0
}
