package oauth2

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
)

func TestDeviceAuthorizationIssueAndPendingPoll(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	if issued["device_code"] == "" || issued["user_code"] == "" || issued["verification_uri"] == "" {
		t.Fatalf("missing required RFC 8628 Section 3.2 fields: %#v", issued)
	}
	if issued["expires_in"].(float64) != float64(mockidp.DeviceAuthorizationTTL/time.Second) {
		t.Fatalf("expires_in = %#v", issued["expires_in"])
	}
	if issued["interval"].(float64) != 5 {
		t.Fatalf("interval = %#v", issued["interval"])
	}

	status, body := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {issued["device_code"].(string)},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusBadRequest || body["error"] != "authorization_pending" {
		t.Fatalf("pending poll status = %d body = %#v", status, body)
	}
}

func TestDeviceAuthorizationSlowDownThenApprove(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	deviceCode := issued["device_code"].(string)
	userCode := issued["user_code"].(string)

	status, body := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {deviceCode},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusBadRequest || body["error"] != "authorization_pending" {
		t.Fatalf("first poll = %d %#v", status, body)
	}
	status, body = postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {deviceCode},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusBadRequest || body["error"] != "slow_down" {
		t.Fatalf("rapid second poll = %d %#v, want slow_down", status, body)
	}

	alice := server.idp.GetDemoUserPresets()[0]
	approveDevice(t, server.server.URL, userCode, alice.Credentials.Email, alice.Credentials.Password, "approve")

	*server.now = server.now.Add(15 * time.Second)
	status, body = postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {deviceCode},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusOK {
		t.Fatalf("approved poll status = %d body = %#v", status, body)
	}
	if body["access_token"] == "" || body["refresh_token"] == "" {
		t.Fatalf("token response missing tokens: %#v", body)
	}
	if body["token_type"] != "Bearer" {
		t.Fatalf("token_type = %#v", body["token_type"])
	}

	// The device_code is spent: its session ended when the tokens were issued.
	status, body = postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {deviceCode},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("poll with a spent device_code = %d %#v, want invalid_grant", status, body)
	}
	if server.idp.PeekDeviceAuthorizationByUserCode(userCode) != nil {
		t.Fatal("the device authorization is still held after its tokens were issued")
	}
}

func TestDeviceAuthorizationDeniedAndExpired(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	alice := server.idp.GetDemoUserPresets()[0]
	approveDevice(t, server.server.URL, issued["user_code"].(string), alice.Credentials.Email, alice.Credentials.Password, "deny")

	status, body := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {issued["device_code"].(string)},
		"client_id":   {"public-app"},
	}, "")
	if status != http.StatusBadRequest || body["error"] != "access_denied" {
		t.Fatalf("denied poll = %d %#v", status, body)
	}

	// expires_in later the device_code has expired. Another device
	// authorization request in between removes the session, and the answer is
	// still expired_token (RFC 8628 Section 3.5), for the denied code too.
	expired := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	*server.now = server.now.Add(time.Duration(expired["expires_in"].(float64)) * time.Second)
	postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	for _, code := range []string{expired["device_code"].(string), issued["device_code"].(string)} {
		status, body = postTokenRequest(t, server.server.URL, url.Values{
			"grant_type":  {mockidp.DeviceCodeGrantType},
			"device_code": {code},
			"client_id":   {"public-app"},
		}, "")
		if status != http.StatusBadRequest || body["error"] != "expired_token" {
			t.Fatalf("expired poll = %d %#v", status, body)
		}
	}
}

// Each answer that ends the polling is shown in Looking Glass with the section
// that defines its error code: access_denied and expired_token in RFC 8628
// Section 3.5, invalid_grant in RFC 6749 Section 5.2.
func TestDevicePollErrorsAreShownInLookingGlass(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	email, password := demoUserCredentials(t, server, "alice")
	poll := func(sessionID, deviceCode string) (int, string) {
		t.Helper()
		form := url.Values{
			"grant_type":  {mockidp.DeviceCodeGrantType},
			"device_code": {deviceCode},
			"client_id":   {"public-app"},
		}
		request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("X-Looking-Glass-Session", sessionID)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body map[string]interface{}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		code, _ := body["error"].(string)
		return response.StatusCode, code
	}

	denied := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	approveDevice(t, server.server.URL, denied["user_code"].(string), email, password, "deny")
	spent := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	approveDevice(t, server.server.URL, spent["user_code"].(string), email, password, "approve")
	if status, body := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {spent["device_code"].(string)},
		"client_id":   {"public-app"},
	}, ""); status != http.StatusOK {
		t.Fatalf("approved poll = %d %#v", status, body)
	}

	for _, want := range []struct {
		deviceCode string
		advance    time.Duration
		errorCode  string
		eventType  lookingglass.EventType
		title      string
		reference  string
	}{
		{denied["device_code"].(string), 0, "access_denied", lookingglass.EventTypeFlowStep, "Device Poll Access Denied", "RFC 8628 Section 3.5"},
		{spent["device_code"].(string), 0, "invalid_grant", lookingglass.EventTypeSecurityWarning, "Device Code Invalid", "RFC 6749 Section 5.2"},
		{denied["device_code"].(string), mockidp.DeviceAuthorizationTTL, "expired_token", lookingglass.EventTypeFlowStep, "Device Code Expired", "RFC 8628 Section 3.5"},
	} {
		*server.now = server.now.Add(want.advance)
		session, _ := createOwnedOAuthSession(t, server.engine)
		if status, code := poll(session.ID, want.deviceCode); status != http.StatusBadRequest || code != want.errorCode {
			t.Fatalf("poll = %d %s, want 400 %s", status, code, want.errorCode)
		}
		stored, ok := server.engine.GetSession(session.ID)
		if !ok {
			t.Fatal("Looking Glass session not found")
		}
		shown := false
		for _, event := range stored.Events {
			if event.Title != want.title {
				continue
			}
			shown = true
			if event.Type != want.eventType {
				t.Errorf("%s: event type = %s, want %s", want.title, event.Type, want.eventType)
			}
			if event.Data["error"] != want.errorCode || event.Data["device_code"] != want.deviceCode || event.Data["client_id"] != "public-app" {
				t.Errorf("%s: event data = %#v", want.title, event.Data)
			}
			if len(event.Annotations) != 1 || event.Annotations[0].Reference != want.reference || event.Annotations[0].Title != want.errorCode {
				t.Errorf("%s: annotations = %#v, want one for %s citing %s", want.title, event.Annotations, want.errorCode, want.reference)
			}
		}
		if !shown {
			t.Errorf("no %q event for a poll answered %s", want.title, want.errorCode)
		}
	}
}

func TestDeviceAuthorizeConfidentialClientMustAuthenticate(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	status, body := postDeviceAuthorizeStatus(t, server.server.URL, url.Values{"client_id": {"demo-app"}})
	if status != http.StatusBadRequest || body["error"] != "unauthorized_client" && body["error"] != "invalid_client" {
		t.Fatalf("confidential device authorize without secret = %d %#v", status, body)
	}
}

func TestDeviceAuthorizePublicClientAndMetadata(t *testing.T) {
	flows := NewPlugin().GetFlowDefinitions()
	var sawDevice, sawROPC bool
	for _, flow := range flows {
		if flow.ID == "device_code" && flow.Executable {
			sawDevice = true
		}
		if flow.ID == "resource_owner" {
			sawROPC = true
		}
	}
	if !sawDevice {
		t.Fatalf("expected executable device_code flow")
	}
	if sawROPC {
		t.Fatalf("resource_owner must not be advertised (RFC 9700 Section 2.4)")
	}
}

func TestDeviceVerificationPageMatchesAuthorizeChrome(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	userCode := issued["user_code"].(string)
	status, html := getDeviceVerification(t, server.server.URL, userCode)
	if status != http.StatusOK {
		t.Fatalf("status = %d body = %s", status, html)
	}
	for _, want := range []string{
		"Sign in - ProtocolSoup",
		"OAuth 2.0 Device Authorization",
		"Public Application (SPA)",
		">Sign In<",
		"Demo Users (click to autofill)",
		"to authorize a device",
		userCode,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("verification HTML missing %q", want)
		}
	}
	if strings.Contains(html, "Authorize a device") {
		t.Fatalf("old device chrome still present")
	}
	peek := server.idp.PeekDeviceAuthorizationByUserCode(userCode)
	if peek == nil || peek.FailedAttempts != 0 {
		t.Fatalf("GET must not count a user_code failure: %#v", peek)
	}
}

// RFC 8628 Section 1, step (D): "The authorization server authenticates the
// end user (via the user agent), and prompts the user to input the user code
// provided by the device client. The authorization server validates the user
// code provided by the user, and prompts the user to accept or decline the
// request." Declining is the authenticated end user's decision as accepting
// is: a deny that arrives without a sign-in is refused, it counts as a failed
// attempt on the user_code (Section 5.1), and the request stays pending.
func TestDeviceAuthorizationIsNotDeniedWithoutASignIn(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	userCode := issued["user_code"].(string)
	poll := url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {issued["device_code"].(string)},
		"client_id":   {"public-app"},
	}

	_, page := getDeviceVerification(t, server.server.URL, userCode)
	if strings.Contains(page, "formnovalidate") {
		t.Fatal("the verification page lets a decision be submitted without the sign-in fields")
	}

	refused := approveDevice(t, server.server.URL, userCode, "", "", "deny")
	if !strings.Contains(refused, "Invalid email or password") {
		t.Fatalf("a deny without a sign-in was not refused: %s", refused)
	}
	if peek := server.idp.PeekDeviceAuthorizationByUserCode(userCode); peek == nil || peek.FailedAttempts != 1 {
		t.Fatalf("a deny without a sign-in must count one user_code failure: %#v", peek)
	}
	status, body := postTokenRequest(t, server.server.URL, poll, "")
	if status != http.StatusBadRequest || body["error"] != "authorization_pending" {
		t.Fatalf("poll after a refused deny = %d %#v, want authorization_pending", status, body)
	}

	email, password := demoUserCredentials(t, server, "alice")
	denied := approveDevice(t, server.server.URL, userCode, email, password, "deny")
	if !strings.Contains(denied, "Device denied - ProtocolSoup") {
		t.Fatalf("a deny after a sign-in did not show the denied page: %s", denied)
	}
	status, body = postTokenRequest(t, server.server.URL, poll, "")
	if status != http.StatusBadRequest || body["error"] != "access_denied" {
		t.Fatalf("poll after a signed-in deny = %d %#v, want access_denied", status, body)
	}
}

// RFC 8628 Section 5.1: "Therefore, it is recommended that the server
// rate-limit user code attempts." The verification page names the client a
// user_code belongs to, so opening it with a user_code is an attempt as much
// as posting the form is. After five attempts that name no pending user_code,
// the network they came from is answered 429 (RFC 6585 Section 4) on both,
// with a Retry-After, and the page no longer says anything about a user_code,
// a correct one included. A validity period later it is admitted again.
func TestDeviceVerificationRateLimitsUserCodeAttempts(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	userCode := issued["user_code"].(string)

	if status, page := getDeviceVerification(t, server.server.URL, userCode); status != http.StatusOK || !strings.Contains(page, "Public Application (SPA)") {
		t.Fatalf("the pending user_code opened with %d", status)
	}
	if status, _ := getDeviceVerification(t, server.server.URL, ""); status != http.StatusOK {
		t.Fatalf("the verification_uri without a user_code opened with %d", status)
	}
	for i, wrong := range []string{"BBBB-BBBB", "CCCC-CCCC", "DDDD-DDDD"} {
		if status, _ := getDeviceVerification(t, server.server.URL, wrong); status != http.StatusOK {
			t.Fatalf("wrong attempt %d by GET answered %d, want 200", i+1, status)
		}
	}
	for i, wrong := range []string{"FFFF-FFFF", "GGGG-GGGG"} {
		if page := approveDevice(t, server.server.URL, wrong, "", "", "approve"); !strings.Contains(page, "Unknown or expired user_code") {
			t.Fatalf("wrong attempt %d by POST was not answered as an unknown user_code", i+4)
		}
	}

	limited, err := http.DefaultClient.Do(deviceVerificationRequest(t, server.server.URL, userCode))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(limited.Body)
	_ = limited.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if limited.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("an attempt after five wrong ones answered %d, want 429", limited.StatusCode)
	}
	if got := limited.Header.Get("Retry-After"); got != strconv.Itoa(int(mockidp.DeviceAuthorizationTTL/time.Second)) {
		t.Errorf("Retry-After = %q, want the %d seconds of a validity period", got, int(mockidp.DeviceAuthorizationTTL/time.Second))
	}
	if got := limited.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q: a 429 response is not stored (RFC 6585 Section 4)", got)
	}
	page := string(raw)
	if !strings.Contains(page, "Too many user_code attempts from this network. Try again in 30 minutes.") {
		t.Errorf("the 429 page does not explain the condition: %s", page)
	}
	if strings.Contains(page, "Public Application (SPA)") || strings.Contains(page, userCode) {
		t.Error("the 429 page says which client the user_code belongs to")
	}

	email, password := demoUserCredentials(t, server, "alice")
	form := url.Values{"user_code": {userCode}, "email": {email}, "password": {password}, "decision": {"approve"}}
	post, err := http.Post(server.server.URL+"/oauth2/device", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	_ = post.Body.Close()
	if post.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("an approval after five wrong attempts answered %d, want 429", post.StatusCode)
	}
	if peek := server.idp.PeekDeviceAuthorizationByUserCode(userCode); peek == nil || peek.Status != mockidp.DeviceAuthPending {
		t.Fatalf("the refused approval changed the device authorization: %#v", peek)
	}

	*server.now = server.now.Add(mockidp.DeviceAuthorizationTTL)
	if status, _ := getDeviceVerification(t, server.server.URL, "HHHH-HHHH"); status != http.StatusOK {
		t.Fatalf("an attempt a validity period later answered %d, want 200", status)
	}
}

// The verification page of RFC 8628 Section 3.3 is where the resource owner
// signs in and approves a device, so it carries the protections RFC 6749
// Sections 10.12 and 10.13 ask of the authorization endpoint: it may not be
// put in a frame, and its form is accepted only from the page itself.
func TestDeviceVerificationPageIsNotFramedAndItsFormRefusesCrossSiteSubmission(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	userCode := issued["user_code"].(string)

	page, err := http.DefaultClient.Do(deviceVerificationRequest(t, server.server.URL, userCode))
	if err != nil {
		t.Fatal(err)
	}
	_ = page.Body.Close()
	if got := page.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := page.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy = %q, want frame-ancestors 'none'", got)
	}
	if got := page.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	email, password := demoUserCredentials(t, server, "alice")
	form := url.Values{"user_code": {userCode}, "email": {email}, "password": {password}, "decision": {"approve"}}
	forged, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/device", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	forged.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forged.Header.Set("Sec-Fetch-Site", "cross-site")
	forged.Header.Set("Origin", "https://attacker.example")
	refused, err := http.DefaultClient.Do(forged)
	if err != nil {
		t.Fatal(err)
	}
	_ = refused.Body.Close()
	if refused.StatusCode != http.StatusForbidden {
		t.Fatalf("a form posted from another site was answered %d, want 403", refused.StatusCode)
	}

	// The refused submission approved nothing: the device is still pending,
	// and the page's own submission approves it.
	_, pending := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":  {mockidp.DeviceCodeGrantType},
		"device_code": {issued["device_code"].(string)},
		"client_id":   {"public-app"},
	}, "")
	if pending["error"] != "authorization_pending" {
		t.Fatalf("after the refused submission the token endpoint answered %v, want authorization_pending", pending)
	}
	if result := approveDevice(t, server.server.URL, userCode, email, password, "approve"); !strings.Contains(result, "Device approved") {
		t.Fatalf("the page's own submission was not approved: %s", result)
	}
}

func TestDeviceVerificationResultNotifiesOpener(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issued := postDeviceAuthorize(t, server.server.URL, url.Values{"client_id": {"public-app"}})
	alice := server.idp.GetDemoUserPresets()[0]
	html := approveDevice(t, server.server.URL, issued["user_code"].(string), alice.Credentials.Email, alice.Credentials.Password, "approve")
	for _, want := range []string{
		`data-approved="true"`,
		"oauth_device_complete",
		"Device approved - ProtocolSoup",
		"window.location.origin",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("result HTML missing %q", want)
		}
	}
}

func postDeviceAuthorize(t *testing.T, serverURL string, form url.Values) map[string]interface{} {
	t.Helper()
	status, body := postDeviceAuthorizeStatus(t, serverURL, form)
	if status != http.StatusOK {
		t.Fatalf("device authorize status = %d body = %#v", status, body)
	}
	return body
}

func postDeviceAuthorizeStatus(t *testing.T, serverURL string, form url.Values) (int, map[string]interface{}) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, serverURL+"/oauth2/device/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// deviceVerificationRequest is the GET a user agent sends to the verification
// URI with the user code in its query (RFC 8628 Section 3.3).
func deviceVerificationRequest(t *testing.T, serverURL, userCode string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, serverURL+"/oauth2/device", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.RawQuery = url.Values{"user_code": {userCode}}.Encode()
	return req
}

func getDeviceVerification(t *testing.T, serverURL, userCode string) (int, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(deviceVerificationRequest(t, serverURL, userCode))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func approveDevice(t *testing.T, serverURL, userCode, email, password, decision string) string {
	t.Helper()
	form := url.Values{
		"user_code": {userCode},
		"email":     {email},
		"password":  {password},
		"decision":  {decision},
	}
	req, err := http.NewRequest(http.MethodPost, serverURL+"/oauth2/device", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device verify status = %d body = %s", resp.StatusCode, raw)
	}
	return string(raw)
}
