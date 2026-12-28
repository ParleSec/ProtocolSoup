package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/google/uuid"
)

// Transmitter handles event generation and delivery
type Transmitter struct {
	storage    *Storage
	encoder    *SETEncoder
	baseURL    string
	httpClient *http.Client
	glass      *glassBox

	// inFlight names the SETs being pushed now, so that one SET is never
	// pushed by two callers at once.
	inFlight sync.Map

	// Event broadcast channels
	eventListeners []chan<- TransmitterEvent
	listenerMu     sync.RWMutex
}

// Delivery skip errors: the Transmitter omits this stream and continues
// fan-out to other Receivers.
var (
	ErrStreamDisabled    = errors.New("stream is disabled")
	ErrEventNotRequested = errors.New("event type not requested by receiver")
)

func skippableDeliveryErr(err error) bool {
	return errors.Is(err, ErrSubjectNotInStream) ||
		errors.Is(err, ErrStreamDisabled) ||
		errors.Is(err, ErrEventNotRequested)
}

// TransmitterEvent represents an event in the transmission pipeline
type TransmitterEvent struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	EventID   string      `json:"event_id"`
	SubjectID string      `json:"subject_id"`
	EventType string      `json:"event_type"`
	SessionID string      `json:"session_id,omitempty"`
	Data      interface{} `json:"data"`
}

// Event pipeline stages
const (
	TransmitterEventActionTriggered = "action_triggered"
	TransmitterEventSETGenerated    = "set_generated"
	TransmitterEventSETSigned       = "set_signed"
	TransmitterEventDeliveryStarted = "delivery_started"
	TransmitterEventDeliverySuccess = "delivery_success"
	TransmitterEventDeliveryFailed  = "delivery_failed"
	TransmitterEventQueued          = "event_queued"
	TransmitterEventHTTPExchange    = "http_exchange"
	TransmitterEventSETDiscarded    = "set_discarded"
	TransmitterEventHeld            = "event_held"
	TransmitterEventSETNotHeld      = "set_not_held"
	TransmitterEventSETAcknowledged = "set_acknowledged"
	TransmitterEventSETErrReported  = "set_err_reported"
)

// NewTransmitter creates a new SSF transmitter
func NewTransmitter(storage *Storage, keySet *crypto.KeySet, baseURL string) *Transmitter {
	encoder := NewSETEncoder(baseURL, keySet)
	return &Transmitter{
		storage:    storage,
		encoder:    encoder,
		baseURL:    baseURL,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// AddEventListener adds a listener for transmitter events
func (t *Transmitter) AddEventListener(ch chan<- TransmitterEvent) {
	t.listenerMu.Lock()
	defer t.listenerMu.Unlock()
	t.eventListeners = append(t.eventListeners, ch)
}

// RemoveEventListener removes an event listener
func (t *Transmitter) RemoveEventListener(ch chan<- TransmitterEvent) {
	t.listenerMu.Lock()
	defer t.listenerMu.Unlock()
	for i, listener := range t.eventListeners {
		if listener == ch {
			t.eventListeners = append(t.eventListeners[:i], t.eventListeners[i+1:]...)
			return
		}
	}
}

// SetGlass attaches the Looking Glass bus used for stream-lab visibility.
func (t *Transmitter) SetGlass(g *glassBox) {
	t.glass = g
}

// broadcast sends an event to Looking Glass and any remaining channel listeners.
func (t *Transmitter) broadcast(event TransmitterEvent) {
	t.glass.emitTransmitter(event)
	t.listenerMu.RLock()
	defer t.listenerMu.RUnlock()
	for _, listener := range t.eventListeners {
		select {
		case listener <- event:
		default:
			log.Printf("[SSF] WARNING: transmitter event channel full, dropping %s event for session %s", event.Type, event.SessionID)
		}
	}
}

// GenerateEvent creates and stores an SSF event
func (t *Transmitter) GenerateEvent(ctx context.Context, streamID string, event SecurityEvent) (*StoredEvent, error) {
	// Get stream configuration
	stream, err := t.storage.GetStream(ctx, streamID)
	if err != nil {
		return nil, fmt.Errorf("stream not found: %w", err)
	}

	// OpenID SSF 1.0 Section 8.1.2.1 on the status of a stream. disabled: "The
	// Transmitter MUST NOT transmit events over the stream and will not hold
	// any events for later transmission." No SET is made for a disabled
	// stream. paused: "The Transmitter MUST NOT transmit events over the
	// stream. The Transmitter SHOULD hold any events it would have transmitted
	// while paused, and SHOULD transmit them when the stream's status becomes
	// "enabled"." The SET is made, signed and held, and SetStreamStatus
	// transmits it. Both sentences say "events", so they cover the Verification
	// and Stream Updated events too.
	if stream.Status == StreamStatusDisabled {
		return nil, ErrStreamDisabled
	}
	held := stream.Status == StreamStatusPaused

	// Verification and stream-updated are framework events ([SSF] §8.1.4,
	// §8.1.5).
	frameworkEvent := event.EventType == EventTypeVerification || event.EventType == EventTypeStreamUpdated

	// Check if event type is requested by receiver.
	// Framework events MAY be sent even when not listed in events_requested ([SSF] §8.1.5).
	if !frameworkEvent {
		eventRequested := false
		for _, requested := range stream.EventsRequested {
			if requested == event.EventType {
				eventRequested = true
				break
			}
		}
		if !eventRequested {
			return nil, fmt.Errorf("%w: %s", ErrEventNotRequested, event.EventType)
		}

		allowed, allowErr := t.storage.SubjectIsTransmittable(ctx, streamID, subjectToClaim(event.Subject))
		if allowErr != nil {
			return nil, allowErr
		}
		if !allowed {
			return nil, ErrSubjectNotInStream
		}
	}

	// Generate event ID
	eventID := uuid.New().String()
	event.ID = eventID
	event.Issuer = stream.Issuer
	event.Audience = stream.Audience
	event.IssuedAt = time.Now()
	if event.EventTimestamp.IsZero() {
		event.EventTimestamp = event.IssuedAt
	}
	// OpenID SSF 1.0 Section 4.1.9: "Transmitters SHOULD set the "txn" claim
	// value in Security Event Tokens (SETs)." No caller states one, so every
	// SET is given a value of its own.
	if event.TransactionID == "" {
		event.TransactionID = uuid.New().String()
	}

	// Broadcast: Action Triggered
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventActionTriggered,
		Timestamp: time.Now(),
		EventID:   eventID,
		SubjectID: event.Subject.Email,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data: map[string]interface{}{
			"subject":  event.Subject,
			"metadata": GetEventMetadata(event.EventType),
		},
	})

	// Encode event data
	eventData, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal event: %w", err)
	}

	// Generate SET token -- use eventID as the JTI so poll responses map correctly
	setToken, err := t.encoder.Encode(event, stream.Audience, eventID)
	if err != nil {
		return nil, fmt.Errorf("failed to encode SET: %w", err)
	}

	signedClaims := claimsFromCompactSET(setToken)
	glassData := map[string]interface{}{
		"token":          setToken,
		"claims":         signedClaims,
		"iss":            signedClaims["iss"],
		"iat":            signedClaims["iat"],
		"jti":            signedClaims["jti"],
		"aud":            signedClaims["aud"],
		"sub_id":         signedClaims["sub_id"],
		"events":         signedClaims["events"],
		"event_uris":     []string{event.EventType},
		"session_in_set": false,
		"algorithm":      "RS256",
	}

	// Broadcast: SET Generated
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventSETGenerated,
		Timestamp: time.Now(),
		EventID:   eventID,
		SubjectID: event.Subject.Email,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data:      glassData,
	})

	// Broadcast: SET Signed
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventSETSigned,
		Timestamp: time.Now(),
		EventID:   eventID,
		SubjectID: event.Subject.Email,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data:      glassData,
	})

	// Find subject ID if exists
	var subjectIDPtr *string
	if email := event.Subject.email(); email != "" {
		subject, err := t.storage.GetSubjectByIdentifier(ctx, streamID, SubjectFormatEmail, email)
		if err == nil && subject != nil {
			subjectIDPtr = &subject.ID
		}
	}

	// Store event
	storedEvent := StoredEvent{
		ID:        eventID,
		StreamID:  streamID,
		SubjectID: subjectIDPtr,
		EventType: event.EventType,
		EventData: string(eventData),
		SETToken:  setToken,
		SessionID: event.SessionID,
		Status:    EventStatusPending,
		CreatedAt: time.Now(),
	}

	if err := t.storage.StoreEvent(ctx, storedEvent); err != nil {
		return nil, fmt.Errorf("failed to store event: %w", err)
	}

	if held {
		t.broadcast(TransmitterEvent{
			Type:      TransmitterEventHeld,
			Timestamp: time.Now(),
			EventID:   eventID,
			SubjectID: event.Subject.Email,
			EventType: event.EventType,
			SessionID: event.SessionID,
			Data: map[string]interface{}{
				"delivery_method": stream.DeliveryMethod,
				"stream_status":   stream.Status,
			},
		})
		return &storedEvent, nil
	}

	// Broadcast: Event Queued
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventQueued,
		Timestamp: time.Now(),
		EventID:   eventID,
		SubjectID: event.Subject.Email,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data: map[string]interface{}{
			"delivery_method": stream.DeliveryMethod,
		},
	})

	// If push delivery, deliver synchronously so the caller can capture all
	// pipeline events (transmitter + receiver) in the same request cycle.
	// The receiver is localhost so this adds ~10-20ms, not seconds.
	if stream.DeliveryMethod == DeliveryMethodPush && stream.DeliveryEndpoint != "" {
		t.deliverEvent(ctx, stream, &storedEvent)
	}

	return &storedEvent, nil
}

// Retry configuration for push delivery
const (
	maxDeliveryRetries     = 3
	initialRetryBackoff    = 1 * time.Second
	maxRetryBackoff        = 8 * time.Second
	retryBackoffMultiplier = 2
)

// pushAcknowledged reports whether a SET Recipient's response acknowledges a
// pushed SET. RFC 8935 Section 2.2: "If the SET is determined to be valid, the
// SET Recipient SHALL acknowledge successful transmission by responding with
// HTTP Response Status Code 202 (Accepted) (see Section 6.3.3 of [RFC7231])."
// No other response is an acknowledgement, another 2xx included.
func pushAcknowledged(statusCode int) bool {
	return statusCode == http.StatusAccepted
}

// pushMayBeRetransmitted reports whether a push that was not acknowledged is
// one the Transmitter transmits again. RFC 8935 Section 2: "The SET
// Transmitter should not retransmit a SET unless the SET Transmitter suspects
// that previous transmissions may have failed due to potentially recoverable
// errors (such as network outage or temporary service interruption at either
// the SET Transmitter or SET Recipient). In all other cases, the SET
// Transmitter SHOULD NOT retransmit a SET."
//
// A push with no response, a server error (5xx), 408 (Request Timeout) and
// 429 (Too Many Requests) are such errors. A 400 is the SET Recipient's report
// that the SET is in error (Section 2.3), and any other response is one the
// same request would be given again.
func pushMayBeRetransmitted(err error, statusCode int) bool {
	return err != nil || statusCode >= http.StatusInternalServerError ||
		statusCode == http.StatusRequestTimeout || statusCode == http.StatusTooManyRequests
}

// deliverEvent pushes a SET, and transmits it again, with exponential backoff,
// only after a failure pushMayBeRetransmitted allows.
func (t *Transmitter) deliverEvent(ctx context.Context, stream *Stream, event *StoredEvent) {
	if _, pushing := t.inFlight.LoadOrStore(event.ID, struct{}{}); pushing {
		return
	}
	defer t.inFlight.Delete(event.ID)

	// Broadcast: Delivery Started
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventDeliveryStarted,
		Timestamp: time.Now(),
		EventID:   event.ID,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data: map[string]interface{}{
			"endpoint":    stream.DeliveryEndpoint,
			"method":      "POST",
			"max_retries": maxDeliveryRetries,
		},
	})

	// Update status to delivering
	_ = t.storage.UpdateEventStatus(ctx, event.ID, EventStatusDelivering)

	backoff := initialRetryBackoff

	for attempt := 1; attempt <= maxDeliveryRetries; attempt++ {
		statusCode, respBody, exchange, err := t.attemptDelivery(ctx, stream, event)

		// Broadcast HTTP exchange for every delivery attempt (success or failure)
		if exchange != nil {
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventHTTPExchange,
				Timestamp: exchange.Timestamp,
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data:      exchange,
			})
		}

		if err == nil && pushAcknowledged(statusCode) {
			// Success
			t.release(ctx, event)

			// Broadcast: Delivery Success
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventDeliverySuccess,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"status_code":   statusCode,
					"response_body": respBody,
					"attempt":       attempt,
				},
			})
			return
		}

		// Build error description
		errorMsg := ""
		if err != nil {
			errorMsg = err.Error()
		} else {
			errorMsg = fmt.Sprintf("HTTP %d: %s", statusCode, respBody)
		}

		if attempt < maxDeliveryRetries && pushMayBeRetransmitted(err, statusCode) {
			// Broadcast: Retry scheduled
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventDeliveryFailed,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"status_code": statusCode,
					"error":       errorMsg,
					"attempt":     attempt,
					"retrying_in": backoff.String(),
				},
			})

			log.Printf("SSF delivery attempt %d/%d failed for event %s: %s (retrying in %s)",
				attempt, maxDeliveryRetries, event.ID, errorMsg, backoff)

			// Wait with exponential backoff, respecting context cancellation
			select {
			case <-ctx.Done():
				t.handleDeliveryFailure(ctx, event, statusCode, respBody, "delivery cancelled: "+ctx.Err().Error(), attempt)
				return
			case <-time.After(backoff):
			}

			// Exponential backoff with cap
			backoff *= time.Duration(retryBackoffMultiplier)
			if backoff > maxRetryBackoff {
				backoff = maxRetryBackoff
			}
		} else {
			// Not an error to transmit again after, or the last attempt.
			t.handleDeliveryFailure(ctx, event, statusCode, respBody, errorMsg, attempt)
			return
		}
	}
}

// attemptDelivery makes a single push delivery attempt per RFC 8935 §2.
// Returns the HTTP status code, response body, captured HTTP exchange, and any transport error.
func (t *Transmitter) attemptDelivery(ctx context.Context, stream *Stream, event *StoredEvent) (int, string, *CapturedHTTPExchange, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", stream.DeliveryEndpoint, bytes.NewReader([]byte(event.SETToken)))
	if err != nil {
		return 0, "", nil, err
	}

	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Accept", "application/json")
	// Looking Glass already records this hop via TransmitterEventHTTPExchange
	// (full SET body, RFC 8935). Skip CaptureMiddleware so Wire is not duplicated.
	req.Header.Set(lookingglass.SkipCaptureHeader, "1")

	// [SSF] §6.1.1: honour Receiver-supplied authorization_header on every push.
	if strings.TrimSpace(stream.AuthorizationHeader) != "" {
		req.Header.Set("Authorization", stream.AuthorizationHeader)
	} else if stream.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+stream.BearerToken)
	}

	// Looking Glass session is a presentation-layer header for the internal
	// receiver only. Never send it to an external conformance push URL. It
	// names the session only on a push over that session's own stream: an
	// event a session fires is also transmitted over the streams of no
	// session, and a SET sent over one of those is not the session's, so the
	// receiver does not act on it for the session.
	if event.SessionID != "" && stream.SessionID == event.SessionID && isInternalPushEndpoint(t.baseURL, stream.DeliveryEndpoint) {
		req.Header.Set(lookingGlassSessionHeader, event.SessionID)
	}

	// Capture request details
	reqHeaders := make(map[string]string)
	for k := range req.Header {
		reqHeaders[k] = req.Header.Get(k)
	}

	exchange := &CapturedHTTPExchange{
		Label:     "Push Delivery (RFC 8935)",
		Timestamp: time.Now(),
		SessionID: event.SessionID,
		Request: HTTPCapture{
			Method:  "POST",
			URL:     stream.DeliveryEndpoint,
			Headers: reqHeaders,
			Body:    event.SETToken,
		},
		Response: HTTPCapture{
			Headers: make(map[string]string),
		},
	}

	startTime := time.Now()
	resp, err := t.httpClient.Do(req)
	exchange.DurationMs = time.Since(startTime).Milliseconds()

	if err != nil {
		exchange.Response.Body = fmt.Sprintf("error: %v", err)
		return 0, "", exchange, err
	}
	defer resp.Body.Close()

	// Capture response details
	exchange.Response.StatusCode = resp.StatusCode
	for k := range resp.Header {
		exchange.Response.Headers[k] = resp.Header.Get(k)
	}

	respBody, _ := io.ReadAll(resp.Body)
	exchange.Response.Body = string(respBody)

	return resp.StatusCode, string(respBody), exchange, nil
}

// release stops holding a SET whose delivery is settled: the SET Recipient
// accepted it, or the Transmitter has given up on it. The request that began
// the delivery may be over by then, so its cancellation does not stop this.
func (t *Transmitter) release(ctx context.Context, event *StoredEvent) {
	if _, err := t.storage.DeleteEvents(context.WithoutCancel(ctx), event.StreamID, []string{event.ID}); err != nil {
		log.Printf("SSF failed to stop holding event %s: %v", event.ID, err)
	}
}

// handleDeliveryFailure records that the Transmitter has stopped transmitting
// a SET that was not acknowledged: after a failure it does not transmit again
// for (pushMayBeRetransmitted), or after its last attempt. The SET is not
// pushed again, so it is not kept.
func (t *Transmitter) handleDeliveryFailure(ctx context.Context, event *StoredEvent, statusCode int, respBody, errorMsg string, attempts int) {
	t.release(ctx, event)

	if errorMsg == "" {
		errorMsg = fmt.Sprintf("HTTP %d: %s", statusCode, respBody)
	}

	// Broadcast: Delivery Failed (final)
	t.broadcast(TransmitterEvent{
		Type:      TransmitterEventDeliveryFailed,
		Timestamp: time.Now(),
		EventID:   event.ID,
		EventType: event.EventType,
		SessionID: event.SessionID,
		Data: map[string]interface{}{
			"status_code":       statusCode,
			"error":             errorMsg,
			"attempts":          attempts,
			"retries_exhausted": attempts >= maxDeliveryRetries,
		},
	})

	log.Printf("SSF delivery failed for event %s after %d attempt(s): %s", event.ID, attempts, errorMsg)
}

// RecordPollAcknowledgements takes in the "ack" and "setErrs" of a poll
// request and returns the SETs the Receiver acknowledged.
//
// A SET named in "ack" or "setErrs" stops being held, and only if it is held
// for this stream. RFC 8936 Section 2.2, of "ack": "Once a SET has been
// acknowledged, the SET Transmitter is released from any obligation to retain
// the SET." A SET the Recipient reported an error for is not transmitted
// again (Section 2.4: "A SET Transmitter MAY limit the number of times it
// attempts to deliver a SET."), so it is not kept either.
func (t *Transmitter) RecordPollAcknowledgements(ctx context.Context, streamID string, ack []string, setErrs map[string]SETError) ([]StoredEvent, error) {
	if len(setErrs) > 0 {
		jtis := make([]string, 0, len(setErrs))
		for jti := range setErrs {
			jtis = append(jtis, jti)
		}
		dropped, err := t.storage.DeleteEvents(ctx, streamID, jtis)
		if err != nil {
			return nil, fmt.Errorf("failed to record setErrs: %w", err)
		}
		for _, event := range dropped {
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventSETErrReported,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"token":       event.SETToken,
					"err":         setErrs[event.ID].Err,
					"description": setErrs[event.ID].Description,
				},
			})
		}
	}
	var acknowledged []StoredEvent
	if len(ack) > 0 {
		var err error
		acknowledged, err = t.storage.DeleteEvents(ctx, streamID, ack)
		if err != nil {
			return nil, fmt.Errorf("failed to acknowledge events: %w", err)
		}
		for _, event := range acknowledged {
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventSETAcknowledged,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"token": event.SETToken,
				},
			})
		}
	}
	return acknowledged, nil
}

// noSETLimit is the maxEvents of a poll request that states none. RFC 8936
// Section 2.2: "If this parameter is omitted, no limit is placed on the number
// of SETs to be returned."
const noSETLimit = -1

// GetPendingEventsForPoll returns the SETs held for a poll stream, oldest
// first, as a poll response carries them: by jti, and whether more are held
// than it returns. A SET stays held, and is returned again, until its
// Recipient names it in "ack" or "setErrs" (RecordPollAcknowledgements).
//
// maxEvents is the request's (RFC 8936 Section 2.2: "An OPTIONAL integer value
// indicating the maximum number of unacknowledged SETs to be returned."). 0 is
// an acknowledge-only request, which is returned no SET, and noSETLimit
// returns every SET held.
//
// Whether more are held is the response's moreAvailable (Section 2.3: "A JSON
// boolean value that indicates if more unacknowledged SETs are available to be
// returned."), so an acknowledge-only request is told of the SETs it left.
func (t *Transmitter) GetPendingEventsForPoll(ctx context.Context, streamID string, maxEvents int) (map[string]string, bool, error) {
	if maxEvents == 0 {
		held, err := t.transmittablePendingEvents(ctx, streamID, 1)
		if err != nil {
			return nil, false, fmt.Errorf("failed to get pending events: %w", err)
		}
		return map[string]string{}, len(held) > 0, nil
	}

	// One SET more than the maximum tells whether more are available.
	limit := noSETLimit
	if maxEvents > 0 {
		limit = maxEvents + 1
	}
	events, err := t.transmittablePendingEvents(ctx, streamID, limit)
	if err != nil {
		return nil, false, fmt.Errorf("failed to get pending events: %w", err)
	}

	moreAvailable := maxEvents > 0 && len(events) > maxEvents
	if moreAvailable {
		events = events[:maxEvents]
	}

	sets := make(map[string]string)
	for _, event := range events {
		sets[event.ID] = event.SETToken
	}

	return sets, moreAvailable, nil
}

// errStreamGone reports that a stream was deleted while a poll waited on it.
var errStreamGone = errors.New("the stream no longer exists")

// AwaitTransmittableSET returns once the Transmitter has a SET it may
// transmit over the stream, or once timeout has passed, with the stream as it
// is then and whether the timeout ended the wait. RFC 8936 Section 2.5: "If no SETs are available at the time of the
// request, the SET Transmitter SHALL delay responding until a SET is
// available or the timeout interval has elapsed unless the poll request
// parameter "returnImmediately" is present with the value "true"." A paused
// or disabled stream has no SET available: the Transmitter transmits nothing
// over it (OpenID SSF 1.0 Section 8.1.2.1).
func (t *Transmitter) AwaitTransmittableSET(ctx context.Context, streamID string, timeout time.Duration) (*Stream, bool, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		changed := t.storage.Changed()
		stream, err := t.storage.GetStreamByID(ctx, streamID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, errStreamGone
		}
		if stream.Status != StreamStatusPaused && stream.Status != StreamStatusDisabled {
			events, err := t.transmittablePendingEvents(ctx, streamID, 1)
			if err != nil {
				return nil, false, err
			}
			if len(events) > 0 {
				return stream, false, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
			return stream, true, nil
		case <-changed:
		}
	}
}

// transmittablePendingEvents returns up to limit SETs held for the stream,
// oldest first, after discarding the held SETs that no Receiver can validate
// any more because the key that signed them has left the JWK Set. RFC 8936
// Section 2: "Transmitters may also discard undelivered SETs under
// deployment-specific conditions, such as if they have not been polled for
// over too long a period of time or if an excessive amount of storage is
// needed to retain them."
func (t *Transmitter) transmittablePendingEvents(ctx context.Context, streamID string, limit int) ([]StoredEvent, error) {
	for {
		events, err := t.storage.GetPendingEvents(ctx, streamID, limit)
		if err != nil {
			return nil, err
		}

		discarded := false
		for _, event := range events {
			kid, published := t.encoder.SigningKeyPublished(event.SETToken)
			if published {
				continue
			}
			if _, err := t.storage.DeleteEvents(ctx, streamID, []string{event.ID}); err != nil {
				return nil, err
			}
			discarded = true

			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventSETDiscarded,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"token":  event.SETToken,
					"kid":    kid,
					"reason": "the key that signed this SET is no longer in the Transmitter's JWK Set",
				},
			})
			log.Printf("SSF discarded undelivered event %s: its signing key %q is no longer in the JWK Set", event.ID, kid)
		}
		if !discarded {
			return events, nil
		}
	}
}

// TriggerVerification sends a verification SET per SSF §7.
// The state parameter is an opaque string echoed in the verification event payload,
// allowing the caller to correlate the response.
func (t *Transmitter) TriggerVerification(ctx context.Context, streamID, state, sessionID string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:      EventTypeVerification,
		EventTimestamp: time.Now(),
		State:          state,
		SessionID:      sessionID, // Looking Glass routing only; never a SET claim
		// Verification events use a minimal subject (the stream itself)
		Subject: SubjectIdentifier{
			Format: SubjectFormatOpaque,
			ID:     streamID,
		},
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerSessionRevoked triggers a session revoked event
func (t *Transmitter) TriggerSessionRevoked(ctx context.Context, streamID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	return t.TriggerSessionRevokedWithSession(ctx, streamID, "", subject, reason, initiator)
}

// TriggerSessionRevokedWithSession triggers a session revoked event with session context
func (t *Transmitter) TriggerSessionRevokedWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeSessionRevoked,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		InitiatingEntity: initiator,
	}
	if reason != "" {
		event.ReasonAdmin = &ReasonInfo{EN: reason}
	}

	// Update subject's active sessions
	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		if subj.ActiveSessions > 0 {
			subj.ActiveSessions--
		}
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerCredentialChange triggers a credential change event
func (t *Transmitter) TriggerCredentialChange(ctx context.Context, streamID string, subject SubjectIdentifier, credentialType, changeType, initiator string) (*StoredEvent, error) {
	return t.TriggerCredentialChangeWithSession(ctx, streamID, "", subject, credentialType, changeType, initiator)
}

// TriggerCredentialChangeWithSession triggers a credential change event with session context
func (t *Transmitter) TriggerCredentialChangeWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, credentialType, changeType, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeCredentialChange,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		CredentialType:   credentialType,
		ChangeType:       changeType, // CAEP §3.3: REQUIRED (create | revoke | update | delete)
		InitiatingEntity: initiator,
		ReasonAdmin:      &ReasonInfo{EN: "Credential " + changeType + " for " + credentialType},
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerDeviceComplianceChange triggers a device compliance change event
func (t *Transmitter) TriggerDeviceComplianceChange(ctx context.Context, streamID string, subject SubjectIdentifier, currentStatus, previousStatus string) (*StoredEvent, error) {
	return t.TriggerDeviceComplianceChangeWithSession(ctx, streamID, "", subject, currentStatus, previousStatus)
}

// TriggerDeviceComplianceChangeWithSession triggers a device compliance change event with session context
func (t *Transmitter) TriggerDeviceComplianceChangeWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, currentStatus, previousStatus string) (*StoredEvent, error) {
	if currentStatus != ComplianceStatusCompliant && currentStatus != ComplianceStatusNonCompliant {
		return nil, fmt.Errorf("current_status MUST be compliant or not-compliant (CAEP §3.5.1)")
	}
	if previousStatus != ComplianceStatusCompliant && previousStatus != ComplianceStatusNonCompliant {
		return nil, fmt.Errorf("previous_status MUST be compliant or not-compliant (CAEP §3.5.1)")
	}
	if subject.Format != SubjectFormatComplex {
		email := subject.email()
		if email == "" {
			email = subject.Email
		}
		subject = deviceComplianceSubject(email, t.baseURL)
	}
	event := SecurityEvent{
		EventType:        EventTypeDeviceComplianceChange,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		CurrentStatus:    currentStatus,
		PreviousStatus:   previousStatus,
		InitiatingEntity: InitiatingEntityPolicy,
		ReasonAdmin:      &ReasonInfo{EN: "Device compliance changed to " + currentStatus},
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerCredentialCompromise triggers a credential compromise event
func (t *Transmitter) TriggerCredentialCompromise(ctx context.Context, streamID string, subject SubjectIdentifier, reason, credentialType string) (*StoredEvent, error) {
	return t.TriggerCredentialCompromiseWithSession(ctx, streamID, "", subject, reason, credentialType)
}

// TriggerCredentialCompromiseWithSession triggers a credential compromise event with session context.
// RISC §2.7: credential_type is REQUIRED and is written into the SET.
func (t *Transmitter) TriggerCredentialCompromiseWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, reason, credentialType string) (*StoredEvent, error) {
	if credentialType == "" {
		credentialType = CredentialTypePassword
	}
	event := SecurityEvent{
		EventType:        EventTypeCredentialCompromise,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		CredentialType:   credentialType,
		InitiatingEntity: InitiatingEntitySystem,
	}
	if reason != "" {
		event.ReasonAdmin = &ReasonInfo{EN: reason}
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerAccountDisabled triggers an account disabled event
func (t *Transmitter) TriggerAccountDisabled(ctx context.Context, streamID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	return t.TriggerAccountDisabledWithSession(ctx, streamID, "", subject, reason, initiator)
}

// TriggerAccountDisabledWithSession triggers an account disabled event with session context
func (t *Transmitter) TriggerAccountDisabledWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeAccountDisabled,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		Reason:           riscAccountDisabledReason(reason),
		InitiatingEntity: initiator,
	}
	if reason != "" {
		event.ReasonAdmin = &ReasonInfo{EN: reason}
	}

	// Update subject status
	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		subj.Status = SubjectStatusDisabled
		subj.ActiveSessions = 0
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerAccountEnabled triggers an account enabled event
func (t *Transmitter) TriggerAccountEnabled(ctx context.Context, streamID string, subject SubjectIdentifier, initiator string) (*StoredEvent, error) {
	return t.TriggerAccountEnabledWithSession(ctx, streamID, "", subject, initiator)
}

// TriggerAccountEnabledWithSession triggers an account enabled event with session context
func (t *Transmitter) TriggerAccountEnabledWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeAccountEnabled,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		InitiatingEntity: initiator,
	}

	// Update subject status
	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		subj.Status = SubjectStatusActive
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerAccountPurged triggers an account purged event
func (t *Transmitter) TriggerAccountPurged(ctx context.Context, streamID string, subject SubjectIdentifier, initiator string) (*StoredEvent, error) {
	return t.TriggerAccountPurgedWithSession(ctx, streamID, "", subject, initiator)
}

// TriggerAccountPurgedWithSession triggers an account purged event with session context
func (t *Transmitter) TriggerAccountPurgedWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeAccountPurged,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		InitiatingEntity: initiator,
	}

	// Update subject status (don't delete, mark as purged for demo)
	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		subj.Status = SubjectStatusPurged
		subj.ActiveSessions = 0
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerIdentifierChanged triggers an identifier changed event
func (t *Transmitter) TriggerIdentifierChanged(ctx context.Context, streamID string, subject SubjectIdentifier, oldValue, newValue string, initiator string) (*StoredEvent, error) {
	return t.TriggerIdentifierChangedWithSession(ctx, streamID, "", subject, oldValue, newValue, initiator)
}

// TriggerIdentifierChangedWithSession triggers an identifier changed event with session context
func (t *Transmitter) TriggerIdentifierChangedWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, oldValue, newValue string, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeIdentifierChanged,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		OldValue:         oldValue,
		NewValue:         newValue,
		InitiatingEntity: initiator,
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerTokenClaimsChange triggers a token claims change event (CAEP §3.2)
func (t *Transmitter) TriggerTokenClaimsChange(ctx context.Context, streamID string, subject SubjectIdentifier, claims map[string]interface{}) (*StoredEvent, error) {
	return t.TriggerTokenClaimsChangeWithSession(ctx, streamID, "", subject, claims)
}

// TriggerTokenClaimsChangeWithSession triggers a token claims change event with session context.
// CAEP §3.2: The "claims" member is a JSON object whose keys are JWT claim names that have changed.
func (t *Transmitter) TriggerTokenClaimsChangeWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, claims map[string]interface{}) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeTokenClaimsChange,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		Claims:           claims,
		InitiatingEntity: InitiatingEntitySystem,
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerIdentifierRecycled triggers an identifier recycled event (RISC §2.6)
func (t *Transmitter) TriggerIdentifierRecycled(ctx context.Context, streamID string, subject SubjectIdentifier, oldValue, newValue string) (*StoredEvent, error) {
	return t.TriggerIdentifierRecycledWithSession(ctx, streamID, "", subject, oldValue, newValue)
}

// TriggerIdentifierRecycledWithSession triggers an identifier recycled event with session context.
// RISC: Includes old-value (previous holder) and new-value (current holder) per the identifier recycling semantics.
func (t *Transmitter) TriggerIdentifierRecycledWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, oldValue, newValue string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeIdentifierRecycled,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		OldValue:         oldValue,
		NewValue:         newValue,
		InitiatingEntity: InitiatingEntitySystem,
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerAccountCredentialChangeRequired triggers a credential change required event (RISC §2.1)
func (t *Transmitter) TriggerAccountCredentialChangeRequired(ctx context.Context, streamID string, subject SubjectIdentifier, reason, initiator string) (*StoredEvent, error) {
	return t.TriggerAccountCredentialChangeRequiredWithSession(ctx, streamID, "", subject, reason, initiator)
}

// TriggerAccountCredentialChangeRequiredWithSession triggers a credential change required event with session context.
// RISC: Signals that the subject must change their credentials.
func (t *Transmitter) TriggerAccountCredentialChangeRequiredWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, reason, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeAccountCredentialChangeRequired,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		Reason:           reason,
		InitiatingEntity: initiator,
		ReasonAdmin:      &ReasonInfo{EN: reason},
	}

	// Mark user as needing password reset
	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		subj.Status = SubjectStatusAtRisk
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerAssuranceLevelChange triggers an assurance level change event
func (t *Transmitter) TriggerAssuranceLevelChange(ctx context.Context, streamID string, subject SubjectIdentifier, currentLevel, previousLevel string) (*StoredEvent, error) {
	return t.TriggerAssuranceLevelChangeWithSession(ctx, streamID, "", subject, currentLevel, previousLevel, AssuranceNamespaceNIST)
}

// TriggerAssuranceLevelChangeWithSession triggers an assurance level change event with session context
func (t *Transmitter) TriggerAssuranceLevelChangeWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, currentLevel, previousLevel, namespace string) (*StoredEvent, error) {
	if namespace == "" {
		namespace = AssuranceNamespaceNIST
	}
	event := SecurityEvent{
		EventType:        EventTypeAssuranceLevelChange,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		CurrentLevel:     currentLevel,  // CAEP §3.4: use current_level, not current_status
		PreviousLevel:    previousLevel, // CAEP §3.4: use previous_level, not previous_status
		Namespace:        namespace,     // CAEP §3.4 REQUIRED
		InitiatingEntity: InitiatingEntitySystem,
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerSessionsRevoked maps the lab action to CAEP session-revoked for all
// sessions. RISC §2.11: new implementations MUST use the CAEP event.
func (t *Transmitter) TriggerSessionsRevoked(ctx context.Context, streamID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	return t.TriggerSessionsRevokedWithSession(ctx, streamID, "", subject, reason, initiator)
}

func (t *Transmitter) TriggerSessionsRevokedWithSession(ctx context.Context, streamID, sessionID string, subject SubjectIdentifier, reason string, initiator string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:        EventTypeSessionRevoked,
		Subject:          subject,
		SessionID:        sessionID,
		EventTimestamp:   time.Now(),
		InitiatingEntity: initiator,
	}
	if reason != "" {
		event.ReasonAdmin = &ReasonInfo{EN: reason}
	}

	subj, err := t.storage.GetSubjectByIdentifier(ctx, streamID, subject.Format, subject.Email)
	if err == nil && subj != nil {
		subj.ActiveSessions = 0
		_ = t.storage.UpdateSubject(ctx, *subj)
	}

	return t.GenerateEvent(ctx, streamID, event)
}

// TriggerStreamUpdated emits a stream-updated SET ([SSF] §8.1.5) with opaque
// sub_id equal to stream_id. Call this before a Transmitter-initiated pause
// or disable, and after a Transmitter-initiated re-enable.
func (t *Transmitter) TriggerStreamUpdated(ctx context.Context, streamID, status, reason, sessionID string) (*StoredEvent, error) {
	event := SecurityEvent{
		EventType:      EventTypeStreamUpdated,
		EventTimestamp: time.Now(),
		SessionID:      sessionID,
		StreamStatus:   status,
		Reason:         reason,
		Subject: SubjectIdentifier{
			Format: SubjectFormatOpaque,
			ID:     streamID,
		},
	}
	return t.GenerateEvent(ctx, streamID, event)
}

// SetStreamStatus writes the status a Receiver asked for and does what OpenID
// SSF 1.0 Section 8.1.2.1 attaches to it. A stream that becomes disabled
// loses the SETs held for it: "The Transmitter MUST NOT transmit events over
// the stream and will not hold any events for later transmission." A paused
// or disabled push stream that becomes enabled is sent the SETs held for it,
// oldest first: "If a Transmitter holds successive events that affect the same
// Subject Principal, then the Transmitter MUST make sure that those events are
// transmitted in the order of time that they were generated OR the Transmitter
// MUST send only the last events that do not require the previous events
// affecting the same Subject Principal to be processed by the Receiver, because
// the previous events are either cancelled by the later events or the previous
// events are outdated." A poll stream needs nothing done here: its next poll
// returns them.
func (t *Transmitter) SetStreamStatus(ctx context.Context, stream *Stream, status string) error {
	previous := stream.Status
	stream.Status = status
	if err := t.storage.UpdateStream(ctx, *stream); err != nil {
		return err
	}

	switch {
	case status == StreamStatusDisabled:
		dropped, err := t.storage.DeleteHeldEvents(ctx, stream.ID)
		if err != nil {
			return err
		}
		for _, event := range dropped {
			t.broadcast(TransmitterEvent{
				Type:      TransmitterEventSETNotHeld,
				Timestamp: time.Now(),
				EventID:   event.ID,
				EventType: event.EventType,
				SessionID: event.SessionID,
				Data: map[string]interface{}{
					"token":         event.SETToken,
					"stream_status": status,
				},
			})
		}
	case status == StreamStatusEnabled && previous != StreamStatusEnabled && previous != "" &&
		stream.DeliveryMethod == DeliveryMethodPush && stream.DeliveryEndpoint != "":
		return t.pushHeldEvents(ctx, stream)
	}
	return nil
}

// pushHeldEvents pushes the SETs held for a push stream, oldest first.
func (t *Transmitter) pushHeldEvents(ctx context.Context, stream *Stream) error {
	heldEvents, err := t.transmittablePendingEvents(ctx, stream.ID, noSETLimit)
	if err != nil {
		return err
	}
	for i := range heldEvents {
		t.deliverEvent(ctx, stream, &heldEvents[i])
	}
	return nil
}

// RetransmitInterruptedPushes pushes the SETs still held for the enabled push
// streams. A push is settled inside the request that fired the event, so a
// SET found here is one whose push was cut off, by the process stopping for
// one. That is the case RFC 8935 Section 2 keeps retransmission for: "The SET
// Transmitter should not retransmit a SET unless the SET Transmitter suspects
// that previous transmissions may have failed due to potentially recoverable
// errors (such as network outage or temporary service interruption at either
// the SET Transmitter or SET Recipient)." The push settles the SET either
// way, so none is held without end.
func (t *Transmitter) RetransmitInterruptedPushes(ctx context.Context) {
	streams, err := t.storage.ListStreams(ctx)
	if err != nil {
		log.Printf("SSF failed to list streams for retransmission: %v", err)
		return
	}
	for i := range streams {
		stream := &streams[i]
		if stream.Status == StreamStatusPaused || stream.Status == StreamStatusDisabled {
			continue
		}
		if stream.DeliveryMethod != DeliveryMethodPush || stream.DeliveryEndpoint == "" {
			continue
		}
		if err := t.pushHeldEvents(ctx, stream); err != nil {
			log.Printf("SSF failed to retransmit the SETs held for stream %s: %v", stream.ID, err)
		}
	}
}

func isInternalPushEndpoint(baseURL, endpoint string) bool {
	if endpoint == "" {
		return false
	}
	base := strings.TrimRight(baseURL, "/")
	if base != "" && (strings.HasPrefix(endpoint, base+"/ssf/receiver/") ||
		strings.HasPrefix(endpoint, base+"/ssf/push")) {
		return true
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		return strings.Contains(parsed.Path, "/ssf/")
	}
	return false
}
