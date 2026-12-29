package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/go-chi/chi/v5"
)

// Bulk operations (RFC 7644 Section 3.7). "Each operation corresponds to a
// single HTTP request against a resource endpoint", so each one is sent
// through the same handlers a single request reaches, with the bulk request's
// own Authorization header: an operation gets the checks, the status code and
// the error body it would get on its own.

// The limits ServiceProviderConfig publishes as bulk.maxOperations and
// bulk.maxPayloadSize.
const (
	bulkMaxOperations  = 1000
	bulkMaxPayloadSize = 1048576
)

// bulkReference is a reference to a resource the same request creates: "The
// "bulkId" attribute value must be prepended with the literal "bulkId:"".
var bulkReference = regexp.MustCompile(`bulkId:([^"\\/\s]+)`)

// bulkPath is the path of an operation: a resource type endpoint, or a
// resource of one.
var bulkPath = regexp.MustCompile(`^/(Users|Groups)(/[^/?]+)?$`)

// recorder is the response of one operation.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *recorder) Write(body []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(body)
}

func (p *Plugin) handleBulk(w http.ResponseWriter, r *http.Request) {
	// "If either limit is exceeded, the service provider MUST return HTTP
	// response code 413 (Payload Too Large). The returned response MUST
	// specify the limit exceeded in the body of the error response."
	body, err := io.ReadAll(io.LimitReader(r.Body, bulkMaxPayloadSize+1))
	if err != nil {
		p.writeError(w, r, "RFC 7644 Section 3.7", ErrBadRequest("Failed to read request body"))
		return
	}
	if len(body) > bulkMaxPayloadSize {
		p.writeError(w, r, "RFC 7644 Section 3.7", &SCIMError{Status: http.StatusRequestEntityTooLarge,
			Detail: fmt.Sprintf("The size of the bulk operation exceeds the maxPayloadSize (%d).", bulkMaxPayloadSize)})
		return
	}
	var request BulkRequest
	if err := json.Unmarshal(body, &request); err != nil {
		p.writeError(w, r, "RFC 7644 Section 3.7", ErrInvalidSyntax(decodeDetail(err)))
		return
	}
	// 'Bulk requests are identified using the following schema URI:
	// "urn:ietf:params:scim:api:messages:2.0:BulkRequest".'
	if scimErr := checkSchemas(request.Schemas, SchemaURNBulkRequest); scimErr != nil {
		p.writeError(w, r, "RFC 7644 Section 3.7", scimErr)
		return
	}
	if len(request.Operations) == 0 {
		p.writeError(w, r, "RFC 7644 Section 3.7", ErrInvalidSyntax("Operations is required"))
		return
	}
	if len(request.Operations) > bulkMaxOperations {
		p.writeError(w, r, "RFC 7644 Section 3.7", &SCIMError{Status: http.StatusRequestEntityTooLarge,
			Detail: fmt.Sprintf("The number of operations in the bulk request exceeds maxOperations (%d).", bulkMaxOperations)})
		return
	}

	results := p.runBulk(r, request)
	failed := 0
	for _, result := range results {
		if !strings.HasPrefix(result.Status, "2") {
			failed++
		}
	}
	p.emitEvent(r, lookingglass.EventTypeFlowStep, "SCIM Bulk Request Processed", map[string]interface{}{
		"operations": len(request.Operations), "processed": len(results), "failed": failed, "failOnErrors": request.FailOnErrors,
	}, "RFC 7644 Section 3.7")

	// "If a bulk job is processed successfully, HTTP response code 200 OK
	// MUST be returned". "The service provider response MUST include the
	// result of all processed operations."
	w.Header().Set("Content-Type", ContentTypeSCIM)
	json.NewEncoder(w).Encode(BulkResponse{Schemas: []string{SchemaURNBulkResponse}, Operations: results})
}

// runBulk performs the operations of a bulk request and returns their
// results in the order the client sent them.
func (p *Plugin) runBulk(r *http.Request, request BulkRequest) []BulkOperationResult {
	operations := request.Operations
	results := make([]*BulkOperationResult, len(operations))
	created := map[string]string{} // bulkId -> the id of the resource it created
	defining := map[string]int{}   // bulkId -> the POST operation that defines it
	// repeated holds each POST operation whose bulkId an earlier operation of
	// the request has, with that operation. bulkId is "The transient
	// identifier of a newly created resource, unique within a bulk request
	// and created by the client."
	repeated := map[int]int{}
	for i, operation := range operations {
		if strings.EqualFold(operation.Method, http.MethodPost) && operation.BulkID != "" {
			if first, defined := defining[operation.BulkID]; defined {
				repeated[i] = first
				continue
			}
			defining[operation.BulkID] = i
		}
	}
	// partial holds the id of a resource created without the references of a
	// circle, by the operation that created it. The operation is finished
	// once the resources it refers to exist.
	partial := map[int]string{}
	errors := 0
	// "failOnErrors": "An integer specifying the number of errors that the
	// service provider will accept before the operation is terminated and an
	// error response is returned."
	stop := func() bool { return request.FailOnErrors > 0 && errors >= request.FailOnErrors }
	finish := func(i int, result BulkOperationResult) {
		results[i] = &result
		if !strings.HasPrefix(result.Status, "2") {
			errors++
		}
	}
	// resolve puts the id of each resource the request has created in place
	// of its reference, and returns the bulkIds that have no resource yet.
	resolve := func(text string) (resolved string, waiting []string) {
		resolved = bulkReference.ReplaceAllStringFunc(text, func(reference string) string {
			bulkID := strings.TrimPrefix(reference, "bulkId:")
			if id, ok := created[bulkID]; ok {
				// "The service provider MUST replace the string
				// "bulkId:qwerty" with the permanent resource id once
				// created."
				return id
			}
			waiting = append(waiting, bulkID)
			return reference
		})
		return resolved, waiting
	}

	// attempt performs operation i if its references are resolved, and
	// reports whether the operation is finished. An operation that refers to
	// a resource a later POST of the request creates has that POST performed
	// first, in its place, so the operations between the two do not overtake
	// it. "A SCIM service provider MAY elect to optimize the sequence of
	// operations received (e.g., to improve processing performance). When
	// doing so, the service provider MUST ensure that the client's intent is
	// preserved and the same stateful result is achieved as for non-optimized
	// processing."
	attempting := map[int]bool{}
	var attempt func(i int) bool
	attempt = func(i int) bool {
		if results[i] != nil {
			return true
		}
		if stop() || attempting[i] {
			return false
		}
		attempting[i] = true
		defer delete(attempting, i)
		operation := operations[i]
		if first, isRepeat := repeated[i]; isRepeat {
			finish(i, bulkFailure(operation, p.baseURL, operation.Path, ErrInvalidValue(fmt.Sprintf("bulkId %q is the bulkId of operation %d of this request: a bulkId is unique within a bulk request", operation.BulkID, first+1))))
			return true
		}
		path, waitingPath := resolve(operation.Path)
		data, waitingData := resolve(string(operation.Data))
		waiting := append(waitingPath, waitingData...)
		if unknown := undefinedBulkID(waiting, defining); unknown != "" {
			finish(i, bulkFailure(operation, p.baseURL, path, ErrInvalidValue(fmt.Sprintf("bulkId:%s refers to no POST operation of this request", unknown))))
			return true
		}
		if len(waiting) > 0 {
			for _, bulkID := range waiting {
				attempt(defining[bulkID])
			}
			path, waitingPath = resolve(operation.Path)
			data, waitingData = resolve(string(operation.Data))
			if len(waitingPath)+len(waitingData) > 0 || stop() {
				return false
			}
		}
		if id, isPartial := partial[i]; isPartial {
			finish(i, p.completeBulkCreate(r, operation, path+"/"+id, []byte(data)))
			delete(partial, i)
			return true
		}
		result, id := p.runBulkOperation(r, operation, path, []byte(data))
		if id != "" && operation.BulkID != "" {
			created[operation.BulkID] = id
		}
		finish(i, result)
		return true
	}

	// breakCircle makes the attempt at a circle of references that operation
	// i waits on. "The service provider MUST try to resolve circular
	// cross-references between resources in a single bulk job but MAY stop
	// after a failed attempt and instead return HTTP status code 409
	// (Conflict)." The attempt: one resource of the circle is created without
	// its references to the others, which gives them an id to refer to, and
	// receives those references once the others exist. It reports whether it
	// performed an operation.
	breakCircle := func(i int) bool {
		seen := map[int]bool{}
		var visit func(k int) bool
		visit = func(k int) bool {
			if seen[k] || results[k] != nil {
				return false
			}
			seen[k] = true
			operation := operations[k]
			data, waiting := resolve(string(operation.Data))
			if p.inBulkCircle(k, operations, results, partial, defining, resolve) {
				if withheld, ok := withoutBulkReferences([]byte(data)); ok {
					result, id := p.runBulkOperation(r, operation, operation.Path, withheld)
					if id == "" {
						finish(k, result)
					} else {
						created[operation.BulkID], partial[k] = id, id
					}
					return true
				}
			}
			_, waitingPath := resolve(operation.Path)
			for _, bulkID := range append(waitingPath, waiting...) {
				if next, defined := defining[bulkID]; defined && visit(next) {
					return true
				}
			}
			return false
		}
		return visit(i)
	}

	// The operations are performed in the order the client sent them. A
	// circle an operation waits on is resolved at that operation's turn, so
	// the operations after it do not overtake it. One that still waits after
	// its turn refers to a circle that could not be resolved or to an
	// operation that failed.
	for i := range operations {
		for !attempt(i) && !stop() && breakCircle(i) {
		}
	}

	var processed []BulkOperationResult
	for i, result := range results {
		if result == nil {
			// A resource created for a circle that could not be closed is
			// removed again: the request asked for it with its references.
			if id, isPartial := partial[i]; isPartial {
				p.runBulkOperation(r, BulkOperation{Method: http.MethodDelete}, operations[i].Path+"/"+id, nil)
			}
			if stop() {
				continue
			}
			failure := bulkFailure(operations[i], p.baseURL, operations[i].Path,
				&SCIMError{Status: http.StatusConflict, Detail: "the operation refers to a bulkId whose resource was not created: a circular reference that could not be resolved, or a reference to a failed operation"})
			result = &failure
		}
		processed = append(processed, *result)
	}
	return processed
}

// undefinedBulkID returns the first of the bulkIds that no POST operation of
// the request defines.
func undefinedBulkID(bulkIDs []string, defining map[string]int) string {
	for _, bulkID := range bulkIDs {
		if _, defined := defining[bulkID]; !defined {
			return bulkID
		}
	}
	return ""
}

// inBulkCircle reports whether the POST operation at index start waits, by
// way of the operations it refers to, on itself.
func (p *Plugin) inBulkCircle(start int, operations []BulkOperation, results []*BulkOperationResult, partial map[int]string,
	defining map[string]int, resolve func(string) (string, []string)) bool {
	if _, isPartial := partial[start]; isPartial || !strings.EqualFold(operations[start].Method, http.MethodPost) || operations[start].BulkID == "" {
		return false
	}
	seen := map[int]bool{}
	var reaches func(i int) bool
	reaches = func(i int) bool {
		_, waiting := resolve(string(operations[i].Data))
		for _, bulkID := range waiting {
			next, defined := defining[bulkID]
			if !defined || results[next] != nil {
				continue
			}
			if next == start {
				return true
			}
			if !seen[next] {
				seen[next] = true
				if reaches(next) {
					return true
				}
			}
		}
		return false
	}
	return reaches(start)
}

// withoutBulkReferences returns the data of a POST operation without the
// values that hold a "bulkId:" reference: the value of a multi-valued
// attribute, or the complex attribute, whose sub-attribute is the reference.
// It reports false when the reference is an attribute of the resource itself,
// which leaves nothing to create the resource without.
func withoutBulkReferences(data []byte) ([]byte, bool) {
	var resource map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&resource); err != nil {
		return nil, false
	}
	// prune reports whether value is, or is an object that holds, a
	// reference; it removes such values from the arrays and objects it walks.
	var prune func(value interface{}) (interface{}, bool)
	prune = func(value interface{}) (interface{}, bool) {
		switch typed := value.(type) {
		case string:
			return typed, bulkReference.MatchString(typed)
		case []interface{}:
			kept := make([]interface{}, 0, len(typed))
			for _, element := range typed {
				if pruned, holds := prune(element); !holds {
					kept = append(kept, pruned)
				}
			}
			return kept, false
		case map[string]interface{}:
			for name, member := range typed {
				pruned, holds := prune(member)
				if _, isString := member.(string); holds && isString {
					return nil, true
				}
				if holds {
					delete(typed, name)
				} else {
					typed[name] = pruned
				}
			}
			return typed, false
		}
		return value, false
	}
	if _, holds := prune(resource); holds {
		return nil, false
	}
	withheld, err := json.Marshal(resource)
	return withheld, err == nil
}

// completeBulkCreate gives a resource that was created for a circle the
// references it was created without, by replacing it with the data of its
// POST operation. The result is the one the POST operation reports.
func (p *Plugin) completeBulkCreate(r *http.Request, operation BulkOperation, path string, data []byte) BulkOperationResult {
	replaced, _ := p.runBulkOperation(r, BulkOperation{Method: http.MethodPut, Data: data}, path, data)
	if !strings.HasPrefix(replaced.Status, "2") {
		p.runBulkOperation(r, BulkOperation{Method: http.MethodDelete}, path, nil)
		failure := bulkFailure(operation, p.baseURL, operation.Path, &SCIMError{Status: http.StatusConflict,
			Detail: "the circular reference could not be resolved: the resource was refused once its references were filled in"})
		return failure
	}
	return BulkOperationResult{Method: operation.Method, BulkID: operation.BulkID, Version: replaced.Version, Location: replaced.Location, Status: strconv.Itoa(http.StatusCreated)}
}

// bulkFailure is the result of an operation that was refused. status: "When
// indicating an error, the "response" attribute MUST contain the detail error
// response as per Section 3.12." location is "REQUIRED in a response, except
// in the event of a POST failure.", so every other operation that names a
// path gets one, whether or not the path is that of a resource.
func bulkFailure(operation BulkOperation, baseURL, path string, scimErr *SCIMError) BulkOperationResult {
	response, _ := json.Marshal(ErrorResponse{
		Schemas:  []string{SchemaURNError},
		ScimType: scimErr.ScimType,
		Detail:   scimErr.Detail,
		Status:   strconv.Itoa(scimErr.Status),
	})
	result := BulkOperationResult{Method: operation.Method, BulkID: operation.BulkID, Status: strconv.Itoa(scimErr.Status), Response: response}
	if !strings.EqualFold(operation.Method, http.MethodPost) && strings.HasPrefix(path, "/") {
		result.Location = baseURL + "/scim/v2" + path
	}
	return result
}

// runBulkOperation performs one operation and returns its result and, for a
// POST that succeeded, the id of the resource it created.
func (p *Plugin) runBulkOperation(r *http.Request, operation BulkOperation, path string, data []byte) (BulkOperationResult, string) {
	method := strings.ToUpper(operation.Method)
	match := bulkPath.FindStringSubmatch(path)
	// method: 'Possible values are "POST", "PUT", "PATCH", or "DELETE".' path:
	// 'If "method" is "POST", the value must specify a resource type
	// endpoint, e.g., /Users or /Groups, whereas all other "method" values
	// must specify the path to a specific resource'. bulkId is "REQUIRED when
	// "method" is "POST"", and data 'when "method" is "POST", "PUT", or
	// "PATCH"'.
	var refusal *SCIMError
	switch {
	case method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete:
		refusal = ErrInvalidSyntax(fmt.Sprintf("method %q is not POST, PUT, PATCH or DELETE", operation.Method))
	case match == nil:
		refusal = ErrInvalidSyntax(fmt.Sprintf("path %q is not /Users, /Groups or a resource of one of them", operation.Path))
	case method == http.MethodPost && match[2] != "":
		refusal = ErrInvalidSyntax("the path of a POST operation must be a resource type endpoint")
	case method != http.MethodPost && match[2] == "":
		refusal = ErrInvalidSyntax(fmt.Sprintf("the path of a %s operation must name a resource", method))
	case method == http.MethodPost && operation.BulkID == "":
		refusal = ErrInvalidValue("bulkId is required for a POST operation")
	case method != http.MethodDelete && len(bytes.TrimSpace(data)) == 0:
		refusal = ErrInvalidValue(fmt.Sprintf("data is required for a %s operation", method))
	}
	if refusal != nil {
		return bulkFailure(operation, p.baseURL, path, refusal), ""
	}

	// The operation is routed afresh: without this, the router would reuse
	// the route of the bulk request itself.
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, (*chi.Context)(nil))
	request, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(data))
	if err != nil {
		return bulkFailure(operation, p.baseURL, path, ErrInvalidSyntax(err.Error())), ""
	}
	request.Header.Set("Content-Type", ContentTypeSCIM)
	for _, name := range []string{"Authorization", "X-Looking-Glass-Session", "User-Agent"} {
		if value := r.Header.Get(name); value != "" {
			request.Header.Set(name, value)
		}
	}
	// version: "The current resource version. Version MAY be used if the
	// service provider supports entity-tags (ETags) (Section 2.3 of
	// [RFC7232]) and "method" is "PUT", "PATCH", or "DELETE"."
	if operation.Version != "" && method != http.MethodPost {
		request.Header.Set("If-Match", operation.Version)
	}
	response := &recorder{header: http.Header{}}
	p.resources.ServeHTTP(response, request)
	if response.status == 0 {
		response.status = http.StatusOK
	}

	result := BulkOperationResult{
		Method:  operation.Method,
		BulkID:  operation.BulkID,
		Version: response.header.Get("ETag"),
		Status:  strconv.Itoa(response.status),
	}
	succeeded := response.status >= 200 && response.status < 300
	if !succeeded {
		// response: "When indicating a response with an HTTP status other
		// than a 200-series response, the response body MUST be included."
		result.Response = json.RawMessage(bytes.TrimSpace(response.body.Bytes()))
	}
	id := ""
	if method == http.MethodPost {
		if succeeded {
			result.Location = response.header.Get("Location")
			id = result.Location[strings.LastIndex(result.Location, "/")+1:]
		}
	} else {
		result.Location = p.baseURL + "/scim/v2" + path
	}
	return result, id
}
