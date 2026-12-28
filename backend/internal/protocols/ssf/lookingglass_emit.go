package ssf

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/google/uuid"
)

const lookingGlassSessionHeader = "X-Looking-Glass-Session"

type glassBox struct {
	engine *lookingglass.Engine
}

func newGlassBox(engine *lookingglass.Engine) *glassBox {
	if engine == nil {
		return nil
	}
	return &glassBox{engine: engine}
}

func (g *glassBox) emitTransmitter(ev TransmitterEvent) {
	if g == nil || g.engine == nil || ev.SessionID == "" {
		return
	}
	b := g.engine.NewEventBroadcaster(ev.SessionID)
	data := eventPayload(ev.Data)
	data["jti"] = ev.EventID
	data["event_id"] = ev.EventID
	data["ssf_source"] = "transmitter"
	data["ssf_stage"] = ev.Type
	data["subject_id"] = ev.SubjectID
	data["event_type"] = ev.EventType
	data["session_in_set"] = false
	data["session_header"] = lookingGlassSessionHeader

	switch ev.Type {
	case TransmitterEventHTTPExchange:
		if exchange := captureToLGExchange(ev.EventID, ev.SessionID, ev.Data); exchange != nil {
			b.EmitHTTPExchange(exchangeLabel(ev.Data, "Transmitter HTTP"), *exchange)
		}
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET delivery hop", withActors(data, "Transmitter", "Receiver"),
			rfcAnnotation("RFC 8935 Section 2.1", `"The "Content-Type" header field of this request MUST be "application/secevent+jwt" as defined in Sections 2.3 and 7.2 of [RFC8417], and the "Accept" header field MUST be "application/json"."`))
	case TransmitterEventActionTriggered:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: security event triggered", withActors(data, "Transmitter", "Transmitter"),
			rfcAnnotation("OpenID SSF 1.0 Section 8", `"The Event Stream also keeps track of what Subjects are of interest to the Receiver, and only events with those Subjects are transmitted on the stream."`))
	case TransmitterEventSETGenerated:
		b.Emit(lookingglass.EventTypeTokenIssued, "Transmitter: SET created", data,
			rfcAnnotation("RFC 8417 Section 2", `"A SET is a JWT [RFC7519] data structure that represents one or more related aspects of a security event that occurred to a subject."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET generated", withActors(data, "Transmitter", "Transmitter"),
			rfcAnnotation("RFC 8417 Section 2.2", `"The value of the "events" claim is a JSON object whose members are name/value pairs whose names are URIs identifying the event statements being expressed."`))
	case TransmitterEventSETSigned:
		b.Emit(lookingglass.EventTypeCryptoOperation, "Transmitter: SET signed (RS256)", data,
			rfcAnnotation("OpenID SSF 1.0 Section 7.1", `"This contains the signing key(s) the Receiver uses to validate signatures from the Transmitter."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET signed", withActors(data, "Transmitter", "Transmitter"),
			rfcAnnotation("OpenID SSF 1.0 Section 4.1.4", `"The signature key can be obtained through "jwks_uri", see Section 7."`))
	case TransmitterEventQueued:
		queued := rfcAnnotation("RFC 8935 Section 2.1", `"To transmit a SET to a SET Recipient, the SET Transmitter makes an HTTP POST request to a TLS-enabled HTTP endpoint provided by the SET Recipient."`)
		if deliveryMethodOf(ev.Data) == DeliveryMethodPoll {
			queued = rfcAnnotation("RFC 8936 Section 2", `"When a SET is available for a SET Recipient, the SET Transmitter queues the SET in a buffer so that a SET Recipient can poll for SETs using HTTP POST."`)
		}
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET queued for delivery", withActors(data, "Transmitter", "Transmitter"), queued)
	case TransmitterEventHeld:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET held while the stream is paused", withActors(data, "Transmitter", "Transmitter"),
			rfcAnnotation("OpenID SSF 1.0 Section 8.1.2.1", `"The Transmitter SHOULD hold any events it would have transmitted while paused, and SHOULD transmit them when the stream's status becomes "enabled"."`))
	case TransmitterEventSETNotHeld:
		b.Emit(lookingglass.EventTypeSecurityWarning, "Transmitter: held SET dropped, the stream is disabled", data,
			rfcAnnotation("OpenID SSF 1.0 Section 8.1.2.1", `"The Transmitter MUST NOT transmit events over the stream and will not hold any events for later transmission."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: held SET dropped, the stream is disabled", withActors(data, "Transmitter", "Transmitter"))
	case TransmitterEventSETAcknowledged:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: acknowledged SET no longer held", withActors(data, "Receiver", "Transmitter"),
			rfcAnnotation("RFC 8936 Section 2.2", `"Once a SET has been acknowledged, the SET Transmitter is released from any obligation to retain the SET."`))
	case TransmitterEventSETErrReported:
		b.Emit(lookingglass.EventTypeSecurityWarning, "Transmitter: SET no longer held, the Receiver reported an error for it", data,
			rfcAnnotation("RFC 8936 Section 2.4", `"A SET Transmitter MAY limit the number of times it attempts to deliver a SET." This Transmitter does not transmit a SET again once the SET Recipient has named it in "setErrs".`))
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: SET no longer held, the Receiver reported an error for it", withActors(data, "Receiver", "Transmitter"))
	case TransmitterEventSETDiscarded:
		b.Emit(lookingglass.EventTypeSecurityWarning, "Transmitter: undelivered SET discarded", data,
			rfcAnnotation("RFC 8936 Section 2", `"Transmitters may also discard undelivered SETs under deployment-specific conditions, such as if they have not been polled for over too long a period of time or if an excessive amount of storage is needed to retain them." The condition here: the key that signed the SET has left the Transmitter's JWK Set, so no Receiver can validate it.`))
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: undelivered SET discarded", withActors(data, "Transmitter", "Transmitter"))
	case TransmitterEventDeliveryStarted:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: push delivery started", withActors(data, "Transmitter", "Receiver"),
			rfcAnnotation("RFC 8935 Section 2.1", `"To transmit a SET to a SET Recipient, the SET Transmitter makes an HTTP POST request to a TLS-enabled HTTP endpoint provided by the SET Recipient."`))
	case TransmitterEventDeliverySuccess:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: push delivery succeeded", withActors(data, "Receiver", "Transmitter"),
			rfcAnnotation("RFC 8935 Section 2.2", `"If the SET is determined to be valid, the SET Recipient SHALL acknowledge successful transmission by responding with HTTP Response Status Code 202 (Accepted) (see Section 6.3.3 of [RFC7231])."`))
	case TransmitterEventDeliveryFailed:
		// What the SET Recipient answered decides which statement applies: a
		// 400 is its report of an invalid SET, another error status is a
		// general HTTP error, a response that is no error is still not the 202
		// that acknowledges a SET, and with no response the SET may be
		// transmitted again.
		failed := rfcAnnotation("RFC 8935 Section 2.3", `"In the event of a general HTTP error condition, the SET Recipient responds with the applicable HTTP Status Code, as defined in Section 6 of [RFC7231]."`)
		switch status := deliveryStatusCode(ev.Data); {
		case status == http.StatusBadRequest:
			failed = rfcAnnotation("RFC 8935 Section 2.3", `"When the SET Recipient detects an error parsing, validating, or authenticating a SET transmitted in a SET Transmission Request, the SET Recipient SHALL respond with an HTTP Response Status Code of 400 (Bad Request)."`)
		case status == 0:
			failed = rfcAnnotation("RFC 8935 Section 2", `"The SET Transmitter MAY transmit the same SET to the SET Recipient multiple times, regardless of the response from the SET Recipient."`)
		case status < http.StatusBadRequest:
			failed = rfcAnnotation("RFC 8935 Section 2.2", `"If the SET is determined to be valid, the SET Recipient SHALL acknowledge successful transmission by responding with HTTP Response Status Code 202 (Accepted) (see Section 6.3.3 of [RFC7231])."`)
		}
		b.Emit(lookingglass.EventTypeSecurityWarning, "Transmitter: push delivery failed", data, failed)
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: push delivery failed", withActors(data, "Transmitter", "Receiver"))
	default:
		b.Emit(lookingglass.EventTypeFlowStep, "Transmitter: "+ev.Type, withActors(data, "Transmitter", "Transmitter"))
	}
}

// emitStreamDeleted tells the Looking Glass session a stream belongs to that
// the Transmitter deleted it after its inactivity_timeout.
func (g *glassBox) emitStreamDeleted(stream Stream) {
	if g == nil || g.engine == nil || stream.SessionID == "" {
		return
	}
	data := map[string]interface{}{
		"ssf_source":         "transmitter",
		"ssf_stage":          "stream_deleted",
		"stream_id":          stream.ID,
		"delivery_method":    stream.DeliveryMethod,
		"inactivity_timeout": stream.inactivityTimeoutSeconds(),
	}
	g.engine.NewEventBroadcaster(stream.SessionID).Emit(lookingglass.EventTypeFlowStep,
		"Transmitter: stream deleted after its inactivity_timeout", withActors(data, "Transmitter", "Transmitter"),
		rfcAnnotation("OpenID SSF 1.0 Section 8.1.1", `"After the timeout duration passes with no eligible activity from the Receiver, as defined below, the Transmitter MAY either pause, disable, or delete the stream."`))
}

// emitNotTransmitted tells a Looking Glass session that a poll on its paused
// or disabled stream was answered without SETs.
func (g *glassBox) emitNotTransmitted(sessionID string, stream Stream) {
	if g == nil || g.engine == nil || sessionID == "" {
		return
	}
	sentence := `"The Transmitter MUST NOT transmit events over the stream."`
	if stream.Status == StreamStatusDisabled {
		sentence = `"The Transmitter MUST NOT transmit events over the stream and will not hold any events for later transmission."`
	}
	data := map[string]interface{}{
		"ssf_source":      "transmitter",
		"ssf_stage":       "not_transmitted",
		"stream_id":       stream.ID,
		"stream_status":   stream.Status,
		"delivery_method": stream.DeliveryMethod,
	}
	g.engine.NewEventBroadcaster(sessionID).Emit(lookingglass.EventTypeFlowStep,
		"Transmitter: no SET transmitted, the stream is "+stream.Status, withActors(data, "Transmitter", "Receiver"),
		rfcAnnotation("OpenID SSF 1.0 Section 8.1.2.1", sentence))
}

// emitLongPoll tells a Looking Glass session how long the Transmitter held a
// poll request on its stream open, and what ended the wait.
func (g *glassBox) emitLongPoll(sessionID string, stream Stream, waited, timeout time.Duration, timedOut bool) {
	if g == nil || g.engine == nil || sessionID == "" {
		return
	}
	title := "Transmitter: long poll answered, a SET is available"
	if timedOut {
		title = "Transmitter: long poll answered, the timeout interval has elapsed"
	}
	data := map[string]interface{}{
		"ssf_source":      "transmitter",
		"ssf_stage":       "long_poll",
		"stream_id":       stream.ID,
		"stream_status":   stream.Status,
		"delivery_method": stream.DeliveryMethod,
		"waited_ms":       waited.Milliseconds(),
		"timeout_seconds": timeout.Seconds(),
		"timed_out":       timedOut,
	}
	g.engine.NewEventBroadcaster(sessionID).Emit(lookingglass.EventTypeFlowStep,
		title, withActors(data, "Transmitter", "Receiver"),
		rfcAnnotation("RFC 8936 Section 2.5", `"If no SETs are available at the time of the request, the SET Transmitter SHALL delay responding until a SET is available or the timeout interval has elapsed unless the poll request parameter "returnImmediately" is present with the value "true"."`))
}

func (g *glassBox) emitReceiver(ev ReceiverEvent) {
	if g == nil || g.engine == nil || ev.SessionID == "" {
		return
	}
	b := g.engine.NewEventBroadcaster(ev.SessionID)
	data := eventPayload(ev.Data)
	data["jti"] = ev.EventID
	data["event_id"] = ev.EventID
	data["ssf_source"] = "receiver"
	data["ssf_stage"] = ev.Type
	data["session_in_set"] = false
	data["session_header"] = lookingGlassSessionHeader

	polled := deliveryMethodOf(ev.Data) == DeliveryMethodPoll

	switch ev.Type {
	case ReceiverEventHTTPExchange:
		if exchange := captureToLGExchange(ev.EventID, ev.SessionID, ev.Data); exchange != nil {
			b.EmitHTTPExchange(exchangeLabel(ev.Data, "Receiver HTTP"), *exchange)
		}
		ref, desc := receiverHopAnnotation(ev.Data)
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: HTTP hop", withActors(data, "Receiver", "Transmitter"),
			rfcAnnotation(ref, desc))
	case ReceiverEventReceived:
		received := rfcAnnotation("RFC 8935 Section 2", `"Upon receipt of a SET, the SET Recipient SHALL validate that all of the following are true:"`)
		if polled {
			received = rfcAnnotation("RFC 8936 Section 2", `"Upon receiving a SET, the SET Recipient reads the SET and validates it in the manner described in Section 2 of [RFC8935]."`)
		}
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET received", withActors(data, "Transmitter", "Receiver"), received)
	case ReceiverEventTransmitterValidated:
		b.Emit(lookingglass.EventTypeSecurityInfo, "Receiver: Transmitter Configuration Metadata validated", data,
			rfcAnnotation("OpenID SSF 1.0 Section 7.2.4", `"The "issuer" value returned MUST be identical to the Issuer URL that was directly used to retrieve the configuration information."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: Transmitter Configuration Metadata validated", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventStreamsValidated:
		b.Emit(lookingglass.EventTypeSecurityInfo, "Receiver: SET iss matches the Stream Configuration data and the Issuer", data,
			rfcAnnotation("OpenID SSF 1.0 Section 4.1.6", `"Receivers MUST validate that this claim matches the "iss" in the Stream Configuration data, as well as the Issuer from which the Receiver requested the Transmitter Configuration data."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET iss matches the Stream Configuration data and the Issuer", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventNotValidated:
		b.Emit(lookingglass.EventTypeSecurityWarning, "Receiver: SET not validated, the Transmitter's data could not be obtained", data,
			rfcAnnotation("OpenID SSF 1.0 Section 7.2.4", `"If any of the validation procedures defined in this specification fail, any operations requiring the information that failed to correctly validate MUST be aborted and the information that failed to validate MUST NOT be used."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET not validated, the Transmitter's data could not be obtained", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventVerified:
		b.Emit(lookingglass.EventTypeSecurityInfo, "Receiver: SET signature verified", data,
			rfcAnnotation("RFC 7515 Section 5.2", `"Validate the JWS Signature against the JWS Signing Input ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload)) in the manner defined for the algorithm being used, which MUST be accurately represented by the value of the "alg" (algorithm) Header Parameter, which MUST be present."`))
		b.Emit(lookingglass.EventTypeTokenValidated, "Receiver: SET validated", data)
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET verified", withActors(data, "Receiver", "Receiver"),
			rfcAnnotation("RFC 8417 Section 2.2", `"The identifier MUST be unique within a particular event feed and MAY be used by clients to track whether a particular SET has already been received."`))
	case ReceiverEventRepeated:
		b.Emit(lookingglass.EventTypeSecurityInfo, "Receiver: SET received again, answered as its first delivery was", data,
			rfcAnnotation("RFC 8935 Section 2", `"The SET Recipient MUST respond as it would if the SET had not been previously received by the SET Recipient."`))
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET received again, answered as its first delivery was", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventPersisted:
		persisted := rfcAnnotation("RFC 8935 Section 2", `"Once the SET has been validated and persisted, the SET Recipient SHOULD immediately return a response indicating that the SET was successfully delivered."`)
		if polled {
			persisted = rfcAnnotation("RFC 8936 Section 2", `"Once a SET is acknowledged, the SET Recipient SHALL be responsible for retention, if needed."`)
		}
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET validated and stored", withActors(data, "Receiver", "Receiver"), persisted)
	case ReceiverEventNotStored:
		notStored := rfcAnnotation("RFC 8935 Section 2.3", `"In the event of a general HTTP error condition, the SET Recipient responds with the applicable HTTP Status Code, as defined in Section 6 of [RFC7231]."`)
		if polled {
			notStored = rfcAnnotation("RFC 8936 Section 2", `"Once a SET is acknowledged, the SET Recipient SHALL be responsible for retention, if needed."`)
		}
		b.Emit(lookingglass.EventTypeSecurityWarning, "Receiver: SET validated and not stored", data, notStored)
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET validated and not stored", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventRefused:
		refused := rfcAnnotation("RFC 8935 Section 2.3", `"When the SET Recipient detects an error parsing, validating, or authenticating a SET transmitted in a SET Transmission Request, the SET Recipient SHALL respond with an HTTP Response Status Code of 400 (Bad Request)."`)
		if polled {
			refused = rfcAnnotation("RFC 8936 Section 2", `"Upon receiving a SET, the SET Recipient reads the SET and validates it in the manner described in Section 2 of [RFC8935]."`)
		}
		b.Emit(lookingglass.EventTypeSecurityWarning, "Receiver: SET refused", data, refused)
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET refused", withActors(data, "Receiver", "Receiver"))
	case ReceiverEventProcessing:
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: processing SET events", withActors(data, "Receiver", "Receiver"),
			rfcAnnotation("RFC 8417 Section 2.2", `"The value of the "events" claim is a JSON object whose members are name/value pairs whose names are URIs identifying the event statements being expressed."`))
	case ReceiverEventProcessed:
		processed := rfcAnnotation("RFC 8935 Section 2", `"Any additional steps SHOULD be executed asynchronously from delivery to minimize the time the SET Transmitter is waiting for a response."`)
		if polled {
			processed = rfcAnnotation("RFC 8936 Section 2.4", `"SET Recipients SHOULD acknowledge receipt before taking any local actions based on the SETs to avoid unnecessary delay in acknowledgement, where possible."`)
		}
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: SET processed", withActors(data, "Receiver", "Receiver"), processed)
	case ReceiverEventResponseAction:
		b.Emit(lookingglass.EventTypeSecurityInfo, "Receiver: response action", data)
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: RP response action", withActors(data, "Receiver", "Receiver"),
			rfcAnnotation("RFC 8417 Section 1", `"Subsequently, a SET recipient, having received a SET, validates and interprets the received SET and takes its own independent actions, if any."`))
	default:
		b.Emit(lookingglass.EventTypeFlowStep, "Receiver: "+ev.Type, withActors(data, "Receiver", "Receiver"))
	}
}

func eventPayload(raw interface{}) map[string]interface{} {
	if raw == nil {
		return map[string]interface{}{}
	}
	if m, ok := raw.(map[string]interface{}); ok {
		out := make(map[string]interface{}, len(m)+8)
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	return map[string]interface{}{"payload": raw}
}

func withActors(data map[string]interface{}, from, to string) map[string]interface{} {
	data["from"] = from
	data["to"] = to
	return data
}

func rfcAnnotation(reference, description string) lookingglass.Annotation {
	return lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeRFCReference,
		Title:       reference,
		Description: description,
		Reference:   reference,
	}
}

func exchangeLabel(raw interface{}, fallback string) string {
	switch v := raw.(type) {
	case *CapturedHTTPExchange:
		if v != nil && v.Label != "" {
			return v.Label
		}
	case CapturedHTTPExchange:
		if v.Label != "" {
			return v.Label
		}
	}
	return fallback
}

func captureToLGExchange(eventID, sessionID string, raw interface{}) *lookingglass.CapturedExchange {
	var cap *CapturedHTTPExchange
	switch v := raw.(type) {
	case *CapturedHTTPExchange:
		cap = v
	case CapturedHTTPExchange:
		copied := v
		cap = &copied
	default:
		return nil
	}
	if cap == nil {
		return nil
	}

	start := cap.Timestamp
	end := cap.Timestamp.Add(time.Duration(cap.DurationMs) * time.Millisecond)
	id := eventID
	if id == "" {
		id = uuid.NewString()
	} else {
		id = fmt.Sprintf("%s-%s", id, strings.ReplaceAll(strings.ToLower(cap.Label), " ", "-"))
	}

	contentType := cap.Request.Headers["Content-Type"]
	if contentType == "" {
		contentType = cap.Request.Headers["content-type"]
	}
	respType := cap.Response.Headers["Content-Type"]
	if respType == "" {
		respType = cap.Response.Headers["content-type"]
	}

	return &lookingglass.CapturedExchange{
		ID:        id,
		SessionID: sessionID,
		Request: lookingglass.CapturedMessage{
			Method:  cap.Request.Method,
			URL:     cap.Request.URL,
			Headers: headerMap(cap.Request.Headers),
			Body:    payload(cap.Request.Body, contentType),
		},
		Response: lookingglass.CapturedMessage{
			Status:     cap.Response.StatusCode,
			StatusText: httpStatusText(cap.Response.StatusCode),
			Headers:    headerMap(cap.Response.Headers),
			Body:       payload(cap.Response.Body, respType),
		},
		Timing: lookingglass.ExchangeTiming{
			StartUnixMicro: start.UnixMicro(),
			EndUnixMicro:   end.UnixMicro(),
			DurationMicro:  cap.DurationMs * 1000,
		},
		Meta: lookingglass.CaptureMeta{
			CaptureSource:            "ssf-protocol",
			HeaderOrderPreserved:     false,
			BodyLimitBytes:           0,
			RequestBodyReadBytes:     int64(len(cap.Request.Body)),
			ResponseBodyWrittenBytes: int64(len(cap.Response.Body)),
			RawReconstructed:         false,
		},
	}
}

func headerMap(in map[string]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = []string{v}
	}
	return out
}

func payload(body, contentType string) *lookingglass.CapturedPayload {
	if body == "" {
		return nil
	}
	return &lookingglass.CapturedPayload{
		Encoding:    "utf-8",
		Data:        body,
		Size:        int64(len(body)),
		Truncated:   false,
		ContentType: contentType,
	}
}

func peekSET(setToken string) (jti string, eventURIs []string, claims map[string]interface{}) {
	eventURIs = []string{}
	claims = map[string]interface{}{}
	if setToken == "" {
		return "", eventURIs, claims
	}
	parts := strings.Split(setToken, ".")
	if len(parts) < 2 {
		return "", eventURIs, claims
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", eventURIs, claims
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", eventURIs, claims
	}
	if v, ok := claims["jti"].(string); ok {
		jti = v
	}
	if events, ok := claims["events"].(map[string]interface{}); ok {
		for uri := range events {
			eventURIs = append(eventURIs, uri)
		}
	}
	return jti, eventURIs, claims
}

func httpStatusText(code int) string {
	if code == 202 {
		return "Accepted"
	}
	if code == 204 {
		return "No Content"
	}
	if code >= 200 && code < 300 {
		return "OK"
	}
	if code >= 400 {
		return "Error"
	}
	return ""
}

// deliveryStatusCode returns the HTTP status code of a push delivery's
// response, or 0 when the delivery got no response.
func deliveryStatusCode(raw interface{}) int {
	data, _ := raw.(map[string]interface{})
	switch v := data["status_code"].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

// deliveryMethodOf returns the delivery method an event's data names.
func deliveryMethodOf(raw interface{}) string {
	data, _ := raw.(map[string]interface{})
	method, _ := data["delivery_method"].(string)
	return method
}

func receiverHopAnnotation(raw interface{}) (string, string) {
	label := strings.ToLower(exchangeLabel(raw, ""))
	if strings.Contains(label, "jwks") {
		return "OpenID SSF 1.0 Section 4.1.4", `"The signature key can be obtained through "jwks_uri", see Section 7."`
	}
	if strings.Contains(label, "transmitter configuration") {
		return "OpenID SSF 1.0 Section 7.2.1", `"A Transmitter Configuration Document MUST be queried using an HTTP "GET" request at the previously specified path."`
	}
	if strings.Contains(label, "stream configuration") {
		return "OpenID SSF 1.0 Section 8.1.1.2", `"The Receiver MUST check the response and confirm that the iss value matches the Issuer from which it received the Transmitter Configuration data."`
	}
	if strings.Contains(label, "caep") || strings.Contains(label, "federation") || strings.Contains(label, "revoke-subject") {
		return "RFC 8417 Section 1", `"While SET recipients will often take actions upon receiving SETs, security events cannot be assumed to be commands or requests."`
	}
	return "RFC 8935 Section 2", `"Upon receipt of a SET, the SET Recipient SHALL validate that all of the following are true:"`
}
