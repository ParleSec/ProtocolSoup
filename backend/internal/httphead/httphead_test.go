package httphead_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/httphead"
	"github.com/go-chi/chi/v5"
)

// testRouter has the three ways a route reaches the server's router: on the
// router itself, on a router mounted under a prefix, and on a router that is
// handed whole paths of the origin.
func testRouter() http.Handler {
	document := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Method", r.Method)
		_, _ = w.Write([]byte(`{"document":true}`))
	}

	mounted := chi.NewRouter()
	mounted.Get("/document", document)
	mounted.Post("/token", document)

	origin := chi.NewRouter()
	origin.Get("/.well-known/document", document)

	router := chi.NewRouter()
	router.Use(httphead.AsGet)
	router.Get("/health", document)
	router.Mount("/plugin", mounted)
	router.Handle("/.well-known/document", origin)
	return router
}

func send(method, path string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	testRouter().ServeHTTP(response, httptest.NewRequest(method, path, nil))
	return response
}

// RFC 9110 Section 9.3.2: "The HEAD method is identical to GET except that the
// server MUST NOT send content in the response." and "The server SHOULD send
// the same header fields in response to a HEAD request as it would have sent
// if the request method had been GET."
func TestHeadIsAnsweredAsGetWithoutContent(t *testing.T) {
	for _, path := range []string{"/health", "/plugin/document", "/.well-known/document"} {
		get, head := send(http.MethodGet, path), send(http.MethodHead, path)

		if get.Code != http.StatusOK || get.Body.String() != `{"document":true}` {
			t.Fatalf("GET %s = %d %q", path, get.Code, get.Body.String())
		}
		if head.Code != get.Code {
			t.Errorf("HEAD %s = %d, GET = %d", path, head.Code, get.Code)
		}
		if head.Body.Len() != 0 {
			t.Errorf("HEAD %s sent content: %q", path, head.Body.String())
		}
		if got, want := head.Header().Get("Content-Type"), get.Header().Get("Content-Type"); got != want {
			t.Errorf("HEAD %s Content-Type = %q, GET sent %q", path, got, want)
		}
		// The handler is the GET handler, and the request it sees is still a
		// HEAD request.
		if got := head.Header().Get("X-Request-Method"); got != http.MethodHead {
			t.Errorf("HEAD %s reached its handler as %q", path, got)
		}
	}
}

// A resource that does not answer GET does not answer HEAD.
func TestHeadIsNotAnsweredWhereGetIsNot(t *testing.T) {
	if response := send(http.MethodHead, "/plugin/token"); response.Code != http.StatusMethodNotAllowed {
		t.Errorf("HEAD of a POST-only resource = %d, want 405", response.Code)
	}
	if response := send(http.MethodHead, "/plugin/absent"); response.Code != http.StatusNotFound {
		t.Errorf("HEAD of no resource = %d, want 404", response.Code)
	}
}

// RFC 9110 Section 15.5.6: "The origin server MUST generate an Allow header
// field in a 405 response containing a list of the target resource's currently
// supported methods."
func TestMethodNotAllowedListsHeadWithGet(t *testing.T) {
	allowed := func(response *httptest.ResponseRecorder) string {
		return strings.Join(response.Header().Values("Allow"), ", ")
	}

	for _, path := range []string{"/health", "/plugin/document", "/.well-known/document"} {
		response := send(http.MethodPost, path)
		if response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d, want 405", path, response.Code)
		}
		if got := allowed(response); got != "GET, HEAD" {
			t.Errorf("POST %s: Allow = %q, want GET, HEAD", path, got)
		}
	}

	response := send(http.MethodGet, "/plugin/token")
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET of a POST-only resource = %d, want 405", response.Code)
	}
	if got := allowed(response); got != "POST" {
		t.Errorf("GET of a POST-only resource: Allow = %q, want POST", got)
	}
}
