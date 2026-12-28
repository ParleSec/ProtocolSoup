// Package httphead holds the one rule about the HEAD method that the
// single-process server and the gateway share.
package httphead

import (
	"bufio"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// AsGet answers HEAD wherever GET is answered. It belongs in the middleware of
// the outermost chi router, inside anything that records the response.
//
// RFC 9110 Section 9.1: "All general-purpose servers MUST support the methods
// GET and HEAD." Section 9.3.2: "The HEAD method is identical to GET except
// that the server MUST NOT send content in the response." A HEAD request is
// therefore routed to the handler registered for GET, by this router and by
// every router it hands the request to, and what that handler writes as
// content is discarded here. Section 9.3.2 goes on: "The server SHOULD send
// the same header fields in response to a HEAD request as it would have sent
// if the request method had been GET." The header fields the handler sets are
// sent as they are.
//
// Section 15.5.6: "The origin server MUST generate an Allow header field in a
// 405 response containing a list of the target resource's currently supported
// methods." Routes are registered for GET alone, so a 405 whose Allow field
// lists GET has HEAD added to it.
func AsGet(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head := r.Method == http.MethodHead
		if head {
			if routing := chi.RouteContext(r.Context()); routing != nil {
				routing.RouteMethod = http.MethodGet
			}
		}
		next.ServeHTTP(&responseWriter{ResponseWriter: w, head: head}, r)
	})
}

// responseWriter drops the content of a response to HEAD and completes the
// Allow field of a 405.
type responseWriter struct {
	http.ResponseWriter
	head        bool
	wroteHeader bool
}

func (w *responseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if status == http.StatusMethodNotAllowed {
			allowHeadWithGet(w.Header())
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(content []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.head {
		return len(content), nil
	}
	return w.ResponseWriter.Write(content)
}

func (w *responseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *responseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// allowHeadWithGet adds HEAD to an Allow field that lists GET and not HEAD.
func allowHeadWithGet(header http.Header) {
	get, head := false, false
	for _, value := range header.Values("Allow") {
		for _, method := range strings.Split(value, ",") {
			switch strings.TrimSpace(method) {
			case http.MethodGet:
				get = true
			case http.MethodHead:
				head = true
			}
		}
	}
	if get && !head {
		header.Add("Allow", http.MethodHead)
	}
}
