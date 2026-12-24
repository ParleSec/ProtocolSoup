package lookingglass

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/google/uuid"
)

// Capture of the HTTP exchanges a server handles, as the http.exchange events
// the Wire tab shows.

const (
	captureSessionHeader   = "X-Looking-Glass-Session"
	captureSessionQueryKey = "lg_session"
	captureBodyLimitBytes  = int64(64 * 1024)
	captureRawLimitBytes   = int64(128 * 1024)
)

type bodyCapture struct {
	limit     int64
	buf       bytes.Buffer
	total     int64
	truncated bool
}

func newBodyCapture(limit int64) *bodyCapture {
	if limit < 0 {
		limit = 0
	}
	return &bodyCapture{limit: limit}
}

func (c *bodyCapture) add(p []byte) {
	if len(p) == 0 {
		return
	}
	c.total += int64(len(p))
	if c.limit == 0 {
		c.truncated = true
		return
	}
	remaining := c.limit - int64(c.buf.Len())
	if remaining <= 0 {
		c.truncated = true
		return
	}
	if int64(len(p)) > remaining {
		c.buf.Write(p[:remaining])
		c.truncated = true
		return
	}
	c.buf.Write(p)
}

func (c *bodyCapture) snapshot() ([]byte, int64, bool) {
	data := c.buf.Bytes()
	copied := make([]byte, len(data))
	copy(copied, data)
	truncated := c.truncated || c.total > int64(len(data))
	return copied, c.total, truncated
}

type captureReadCloser struct {
	rc      io.ReadCloser
	capture *bodyCapture
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.capture.add(p[:n])
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	return c.rc.Close()
}

type captureResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	capture     *bodyCapture
	tlsOverride *TLSInfo
	// head is set for a response to HEAD. RFC 9110 Section 9.3.2: "The HEAD
	// method is identical to GET except that the server MUST NOT send content
	// in the response." What the handler writes is not sent, so it is not
	// recorded as the response's content.
	head bool
}

func newCaptureResponseWriter(w http.ResponseWriter, capture *bodyCapture) *captureResponseWriter {
	return &captureResponseWriter{
		ResponseWriter: w,
		status:         http.StatusOK,
		capture:        capture,
	}
}

func (w *captureResponseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *captureResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	if n > 0 && !w.head {
		w.capture.add(p[:n])
	}
	return n, err
}

func (w *captureResponseWriter) Status() int {
	if w.wroteHeader {
		return w.status
	}
	return http.StatusOK
}

func (w *captureResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *captureResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *captureResponseWriter) Push(target string, opts *http.PushOptions) error {
	if pusher, ok := w.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *captureResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *captureResponseWriter) SetTLSInfo(info *TLSInfo) {
	w.tlsOverride = info
}

// CaptureMiddleware records the HTTP exchange of every request that names a
// Looking Glass session, in the X-Looking-Glass-Session header or the
// lg_session query parameter.
func CaptureMiddleware(lg *Engine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sessionID := captureSessionID(r)
			if lg == nil || sessionID == "" || r.Header.Get(SkipCaptureHeader) != "" {
				next.ServeHTTP(w, r)
				return
			}
			serveAndCapture(lg, w, r, next, func() string { return sessionID })
		})
	}
}

type exchangeAttributionKey struct{}

// exchangeAttribution is written by the handler and read after it returns,
// both on the goroutine serving the request.
type exchangeAttribution struct {
	sessionID string
}

// AttributedCaptureMiddleware records the HTTP exchange of a request that
// names no Looking Glass session, and keeps it only when the handler
// attributes the request to a session with AttributeExchange.
//
// It is for an endpoint whose caller is outside Looking Glass while the
// transaction the request belongs to was started from a session: the server
// learns the session from the grant the request redeems, not from the request.
// A request that names a session is left to CaptureMiddleware, so no exchange
// is recorded twice. A request the handler attributes to no session is not
// recorded.
func AttributedCaptureMiddleware(lg *Engine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if lg == nil || captureSessionID(r) != "" || r.Header.Get(SkipCaptureHeader) != "" {
				next.ServeHTTP(w, r)
				return
			}
			attribution := &exchangeAttribution{}
			r = r.WithContext(context.WithValue(r.Context(), exchangeAttributionKey{}, attribution))
			serveAndCapture(lg, w, r, next, func() string { return attribution.sessionID })
		})
	}
}

// AttributeExchange names the session the exchange of r belongs to. It has an
// effect only on a route behind AttributedCaptureMiddleware, for a request
// that named no session of its own, and with a non-empty sessionID.
func AttributeExchange(r *http.Request, sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	if attribution, ok := r.Context().Value(exchangeAttributionKey{}).(*exchangeAttribution); ok {
		attribution.sessionID = sessionID
	}
}

// serveAndCapture serves r with next while recording the request and response,
// then emits the exchange to the session that session returns. session is
// called after next returns; an empty result discards the recording.
func serveAndCapture(lg *Engine, w http.ResponseWriter, r *http.Request, next http.Handler, session func() string) {
	start := time.Now()
	requestCapture := newBodyCapture(captureBodyLimitBytes)
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &captureReadCloser{rc: r.Body, capture: requestCapture}
	}

	responseCapture := newBodyCapture(captureBodyLimitBytes)
	captureWriter := newCaptureResponseWriter(w, responseCapture)
	captureWriter.head = r.Method == http.MethodHead

	next.ServeHTTP(captureWriter, r)

	end := time.Now()

	sessionID := session()
	if sessionID == "" {
		return
	}
	exchange := buildCapturedExchange(sessionID, r, captureWriter, requestCapture, responseCapture, start, end)
	title := "HTTP Exchange " + r.Method + " " + exchange.Request.URL
	lg.NewEventBroadcaster(sessionID).EmitHTTPExchange(title, exchange)
}

func captureSessionID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if sessionID := r.Header.Get(captureSessionHeader); sessionID != "" {
		return sessionID
	}
	return r.URL.Query().Get(captureSessionQueryKey)
}

func buildCapturedExchange(
	sessionID string,
	r *http.Request,
	w *captureResponseWriter,
	requestCapture *bodyCapture,
	responseCapture *bodyCapture,
	start time.Time,
	end time.Time,
) CapturedExchange {
	requestHeaders := cloneHeader(r.Header)
	if _, present := requestHeaders[OwnerTokenHeader]; present {
		requestHeaders[OwnerTokenHeader] = []string{"[REDACTED]"}
	}
	if r.Host != "" && len(requestHeaders["Host"]) == 0 {
		requestHeaders["Host"] = []string{r.Host}
	}

	persistedRequestCapture := redactPrivateJWKRegistrationCapture(r, requestCapture)
	requestBody := payloadFromCapture(persistedRequestCapture, r.Header.Get("Content-Type"))
	requestRaw := rawPayload(buildRawRequest(r, requestHeaders, persistedRequestCapture), captureRawLimitBytes, r.Header.Get("Content-Type"))

	responseHeaders := cloneHeader(w.Header())
	status := w.Status()
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Unknown"
	}

	responseBody := payloadFromCapture(responseCapture, w.Header().Get("Content-Type"))
	responseRaw := rawPayload(buildRawResponse(r.Proto, status, statusText, responseHeaders, responseCapture), captureRawLimitBytes, w.Header().Get("Content-Type"))

	tlsInfo := buildTLSInfo(r.TLS)
	if tlsInfo == nil && w != nil && w.tlsOverride != nil {
		tlsInfo = w.tlsOverride
	}

	return CapturedExchange{
		ID:        uuid.NewString(),
		SessionID: sessionID,
		Request: CapturedMessage{
			Method:  r.Method,
			URL:     requestURL(r),
			Host:    r.Host,
			Proto:   r.Proto,
			Headers: requestHeaders,
			Body:    requestBody,
			Raw:     requestRaw,
		},
		Response: CapturedMessage{
			Status:     status,
			StatusText: statusText,
			Proto:      r.Proto,
			Headers:    responseHeaders,
			Body:       responseBody,
			Raw:        responseRaw,
		},
		Timing: ExchangeTiming{
			StartUnixMicro: start.UnixMicro(),
			EndUnixMicro:   end.UnixMicro(),
			DurationMicro:  end.Sub(start).Microseconds(),
		},
		TLS: tlsInfo,
		Meta: CaptureMeta{
			CaptureSource:            "middleware",
			HeaderOrderPreserved:     false,
			BodyLimitBytes:           captureBodyLimitBytes,
			RequestBodyReadBytes:     requestCapture.total,
			ResponseBodyWrittenBytes: responseCapture.total,
			RawReconstructed:         true,
		},
	}
}

func redactPrivateJWKRegistrationCapture(r *http.Request, capture *bodyCapture) *bodyCapture {
	if r == nil || capture == nil ||
		!strings.HasSuffix(r.URL.Path, "/demo/clients/machine-client-pkjwt/jwks") {
		return capture
	}
	raw, _, truncated := capture.snapshot()
	privateMembers, err := internalcrypto.PrivateJWKMembers(raw)
	if err == nil && len(privateMembers) == 0 {
		return capture
	}

	redacted := []byte(`{"redacted":"invalid or private JWKS registration body"}`)
	if err == nil {
		var document map[string]interface{}
		if json.Unmarshal(raw, &document) == nil {
			if keys, ok := document["keys"].([]interface{}); ok {
				for _, item := range keys {
					key, ok := item.(map[string]interface{})
					if !ok {
						continue
					}
					for _, member := range privateMembers {
						if _, present := key[member]; present {
							key[member] = "[REDACTED]"
						}
					}
				}
				if encoded, marshalErr := json.Marshal(document); marshalErr == nil {
					redacted = encoded
				}
			}
		}
	}
	sanitized := newBodyCapture(capture.limit)
	sanitized.add(redacted)
	sanitized.truncated = truncated
	return sanitized
}

func requestURL(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL != nil {
		if uri := r.URL.RequestURI(); uri != "" {
			return uri
		}
		return r.URL.String()
	}
	return ""
}

func cloneHeader(header http.Header) map[string][]string {
	if header == nil {
		return nil
	}
	clone := make(map[string][]string, len(header))
	for key, values := range header {
		copied := make([]string, len(values))
		copy(copied, values)
		clone[key] = copied
	}
	return clone
}

func buildRawRequest(r *http.Request, headers map[string][]string, capture *bodyCapture) []byte {
	body, _, _ := capture.snapshot()
	return RawRequest(r.Method, requestURL(r), r.Proto, headers, body)
}

func buildRawResponse(proto string, status int, statusText string, headers map[string][]string, capture *bodyCapture) []byte {
	body, _, _ := capture.snapshot()
	return RawResponse(proto, status, statusText, headers, body)
}

func payloadFromCapture(capture *bodyCapture, contentType string) *CapturedPayload {
	if capture == nil {
		return nil
	}
	body, total, truncated := capture.snapshot()
	if total == 0 && len(body) == 0 && !truncated {
		return nil
	}
	return EncodePayload(body, total, truncated, contentType)
}

func rawPayload(raw []byte, limit int64, contentType string) *CapturedPayload {
	if len(raw) == 0 {
		return nil
	}
	total := int64(len(raw))
	truncated := false
	if limit > 0 && total > limit {
		raw = raw[:limit]
		truncated = true
	}
	return EncodePayload(raw, total, truncated, contentType)
}

func buildTLSInfo(state *tls.ConnectionState) *TLSInfo {
	if state == nil {
		return nil
	}
	version := tls.VersionName(state.Version)
	if version == "" {
		version = "0x" + strconv.FormatUint(uint64(state.Version), 16)
	}
	cipher := tls.CipherSuiteName(state.CipherSuite)
	if cipher == "" {
		cipher = "0x" + strconv.FormatUint(uint64(state.CipherSuite), 16)
	}
	peerCerts := make([]string, 0, len(state.PeerCertificates))
	for _, cert := range state.PeerCertificates {
		if cert == nil {
			continue
		}
		peerCerts = append(peerCerts, cert.Subject.String())
	}

	verifiedChainLength := 0
	chainCerts := state.PeerCertificates
	if len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		chainCerts = state.VerifiedChains[0]
		verifiedChainLength = len(state.VerifiedChains[0])
	}

	var clientCert *CertificateInfo
	clientChain := make([]CertificateInfo, 0, len(chainCerts))
	for _, cert := range chainCerts {
		info := CertificateInfoFromX509(cert)
		if info == nil {
			continue
		}
		if clientCert == nil {
			clientCert = info
		}
		clientChain = append(clientChain, *info)
	}

	return &TLSInfo{
		Version:             version,
		CipherSuite:         cipher,
		ServerName:          state.ServerName,
		NegotiatedProtocol:  state.NegotiatedProtocol,
		PeerCertificates:    peerCerts,
		ClientCert:          clientCert,
		ClientChain:         clientChain,
		MutualTLS:           clientCert != nil,
		VerifiedChainLength: verifiedChainLength,
		Source:              "inbound",
	}
}
