package oauth2

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/gel"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

func (p *Plugin) deviceVerificationURL() string {
	return strings.TrimRight(p.baseURL, "/") + "/oauth2/device"
}

// handleDeviceAuthorize implements RFC 8628 Section 3.1.
func (p *Plugin) handleDeviceAuthorize(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)
	if err := r.ParseForm(); err != nil {
		writeOAuth2Error(w, "invalid_request", "Invalid form data", "")
		return
	}
	if repeated := repeatedParameter(r.PostForm, "client_id", "client_secret", "scope"); repeated != "" {
		p.emitRepeatedParameter(sessionID, "/oauth2/device/authorize", repeated, "RFC 8628 Section 3.1")
		writeOAuth2Error(w, "invalid_request", "Request parameters MUST NOT be included more than once (RFC 8628 Section 3.1)", "")
		return
	}

	client, clientAuthMethod, ok := p.authenticateDeviceClient(w, r, sessionID, "device_authorization")
	if !ok {
		return
	}
	if !clientHasGrant(client, mockidp.DeviceCodeGrantType) {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Unauthorized Grant Type", map[string]interface{}{
			"client_id":  client.ID,
			"grant_type": mockidp.DeviceCodeGrantType,
		})
		writeOAuth2Error(w, "unauthorized_client", "Client not authorized for this grant type", "")
		return
	}

	scope, scopeOK := p.grantedScopeOrError(w, sessionID, client, r.PostForm.Get("scope"))
	if !scopeOK {
		return
	}
	// RFC 8707 Section 2: a "resource" parameter is checked when the
	// authorization is requested, before the user is asked to approve it.
	if _, rejected := p.tokenAudience(r.PostForm["resource"], scope); rejected != nil {
		p.emitTargetRejected(sessionID, "/oauth2/device/authorize", r.PostForm["resource"], scope, rejected)
		writeOAuth2Error(w, rejected.code, rejected.description, "")
		return
	}

	now := p.now()
	auth, err := p.mockIdP.CreateDeviceAuthorization(client.ID, scope, sessionID, now)
	if err != nil {
		writeOAuth2ErrorStatus(w, http.StatusInternalServerError, "server_error", "Failed to create device authorization", "")
		return
	}

	verificationURI := p.deviceVerificationURL()
	verificationURIComplete := verificationURI + "?user_code=" + url.QueryEscape(auth.UserCode)

	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Authorization Issued", map[string]interface{}{
		"step":                      1,
		"from":                      "Authorization Server",
		"to":                        "Device Client",
		"client_id":                 client.ID,
		"client_auth_method":        clientAuthMethod,
		"user_code":                 auth.UserCode,
		"verification_uri":          verificationURI,
		"verification_uri_complete": verificationURIComplete,
		"expires_in":                int(mockidp.DeviceAuthorizationTTL / time.Second),
		"interval":                  int(auth.Interval / time.Second),
		"scope":                     scope,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Device Authorization Response",
		Description: "The authorization server issues a high-entropy device_code for polling and a short user_code the person types on a second device.",
		Reference:   "RFC 8628 Section 3.2",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeSecurityHint,
		Title:       "User Code Entropy",
		Description: "The user_code uses the RFC 8628 Section 6.1 base-20 alphabet. Brute force is mitigated by a short lifetime and a five-attempt lockout.",
		Reference:   "RFC 8628 Section 5.1",
		Severity:    "info",
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"device_code":               auth.DeviceCode,
		"user_code":                 auth.UserCode,
		"verification_uri":          verificationURI,
		"verification_uri_complete": verificationURIComplete,
		"expires_in":                int(mockidp.DeviceAuthorizationTTL / time.Second),
		"interval":                  int(auth.Interval / time.Second),
	})
}

// handleDeviceVerification serves RFC 8628 Section 3.3 user interaction.
func (p *Plugin) handleDeviceVerification(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		p.handleDeviceVerificationSubmit(w, r)
		return
	}
	sessionID := p.getSessionFromRequest(r)
	userCode := r.URL.Query().Get("user_code")
	// A verification_uri_complete carries a user_code, and the page it opens
	// names the client that code belongs to: opening it is an attempt at a
	// user_code as much as posting the form is.
	if strings.TrimSpace(userCode) != "" && !p.admitUserCodeAttempt(w, r, sessionID, userCode) {
		return
	}
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Verification Page", map[string]interface{}{
		"step":      2,
		"from":      "End User",
		"to":        "Authorization Server",
		"user_code": userCode,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "User Interaction",
		Description: "The authorization server authenticates the end user, accepts the user_code, and asks them to approve or deny the device.",
		Reference:   "RFC 8628 Section 3.3",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeSecurityHint,
		Title:       "Confirm the Device",
		Description: "It is RECOMMENDED to inform the user that they are authorizing a device and to confirm that the device is in their possession.",
		Reference:   "RFC 8628 Section 5.4",
		Severity:    "warning",
	})
	p.writeDeviceVerificationPage(w, userCode, sessionID, "")
}

func (p *Plugin) handleDeviceVerificationSubmit(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)
	// The verification page is where the resource owner signs in and decides,
	// so it is protected as the authorization endpoint's sign-in page is
	// (RFC 6749 Sections 10.12 and 10.13): its form is posted only by the page
	// this server rendered.
	if err := p.endUserPages.CheckSubmission(r); err != nil {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Device Verification Form Submission Refused", map[string]interface{}{
			"from":           "User Agent",
			"to":             "Authorization Server",
			"status":         http.StatusForbidden,
			"sec_fetch_site": r.Header.Get("Sec-Fetch-Site"),
			"origin":         r.Header.Get("Origin"),
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "Cross-Site Request Forgery",
			Description: "The browser reports that the device verification form was posted from another origin. The form is posted only by the page this server rendered, so the submission is refused before anything in it is read.",
			Reference:   "RFC 6749 Section 10.12",
			Severity:    "warning",
		})
		writeOAuth2ErrorStatus(w, http.StatusForbidden, "invalid_request", "The device verification form was submitted from another origin", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuth2Error(w, "invalid_request", "Invalid form data", "")
		return
	}

	userCode := r.FormValue("user_code")
	email := r.FormValue("email")
	password := r.FormValue("password")
	decision := r.FormValue("decision")
	now := p.now()

	if strings.TrimSpace(userCode) == "" {
		p.writeDeviceVerificationPage(w, userCode, sessionID, "user_code is required")
		return
	}
	if !p.admitUserCodeAttempt(w, r, sessionID, userCode) {
		return
	}

	if p.mockIdP.UserCodeLocked(userCode) {
		p.writeDeviceVerificationPage(w, userCode, sessionID, "Too many attempts for this user_code")
		return
	}

	auth, found := p.mockIdP.LookupDeviceAuthorizationByUserCode(userCode, now)
	if !found {
		p.mockIdP.RecordUserCodeFailure(userCode)
		p.writeDeviceVerificationPage(w, userCode, sessionID, "Unknown or expired user_code")
		return
	}
	if sessionID == "" {
		sessionID = auth.SessionID
	}

	p.emitEvent(sessionID, lookingglass.EventTypeRequestSent, "Device User Code Submitted", map[string]interface{}{
		"user_code": auth.UserCode,
		"client_id": auth.ClientID,
		"endpoint":  "/oauth2/device",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "User Code Binding",
		Description: "The user_code identifies the pending device authorization so the person can approve it on a browser they control.",
		Reference:   "RFC 8628 Section 3.3",
	})

	// RFC 8628 Section 1, step (D): "The authorization server authenticates
	// the end user (via the user agent), and prompts the user to input the
	// user code provided by the device client." The decision that follows is
	// the authenticated end user's, so a deny is refused without a sign-in
	// exactly as an approval is.
	user, err := p.mockIdP.ValidateCredentials(email, password)
	if err != nil {
		p.mockIdP.RecordUserCodeFailure(userCode)
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Device User Authentication Failed", map[string]interface{}{
			"email":     email,
			"user_code": auth.UserCode,
		})
		p.writeDeviceVerificationPage(w, userCode, sessionID, "Invalid email or password")
		return
	}

	if decision == "deny" {
		if err := p.mockIdP.DenyDeviceAuthorization(userCode, now); err != nil {
			p.writeDeviceVerificationPage(w, userCode, sessionID, "This user_code cannot be denied")
			return
		}
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Authorization Denied", map[string]interface{}{
			"user_code": auth.UserCode,
			"client_id": auth.ClientID,
			"user_id":   user.ID,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "access_denied",
			Description: "The authorization request was denied. Subsequent token polls return access_denied and the client MUST stop polling.",
			Reference:   "RFC 8628 Section 3.5",
		})
		p.writeDeviceVerificationResultPage(w, false, auth.UserCode)
		return
	}

	if err := p.mockIdP.AuthorizeDeviceAuthorization(userCode, user.ID, now); err != nil {
		p.writeDeviceVerificationPage(w, userCode, sessionID, "This user_code cannot be approved")
		return
	}

	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Authorization Approved", map[string]interface{}{
		"user_code": auth.UserCode,
		"client_id": auth.ClientID,
		"user_id":   user.ID,
		"email":     user.Email,
		"scope":     auth.Scope,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Return to the Device",
		Description: "Once the user interaction is complete, the server instructs the user to return to their device. The device obtains tokens by polling, not by a return channel.",
		Reference:   "RFC 8628 Section 3.3",
	})
	p.writeDeviceVerificationResultPage(w, true, auth.UserCode)
}

func (p *Plugin) handleDeviceCodeGrant(w http.ResponseWriter, r *http.Request, sessionID string, dpopJKT string) {
	deviceCode := r.PostForm.Get("device_code")
	if deviceCode == "" {
		writeOAuth2Error(w, "invalid_request", "device_code is required", "")
		return
	}

	client, _, ok := p.authenticateDeviceClient(w, r, sessionID, "device_code")
	if !ok {
		return
	}
	if !clientHasGrant(client, mockidp.DeviceCodeGrantType) {
		writeOAuth2Error(w, "unauthorized_client", "Client not authorized for this grant type", "")
		return
	}

	outcome, auth := p.mockIdP.PollDeviceAuthorization(deviceCode, client.ID, p.now())
	switch outcome {
	case mockidp.DevicePollPending:
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Authorization Pending", map[string]interface{}{
			"error":    "authorization_pending",
			"interval": int(auth.Interval / time.Second),
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "authorization_pending",
			Description: "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps. The client MUST wait at least interval seconds before polling again.",
			Reference:   "RFC 8628 Section 3.5",
		})
		writeOAuth2Error(w, "authorization_pending", "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps", "")
		return
	case mockidp.DevicePollSlowDown:
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "Device Poll Slow Down", map[string]interface{}{
			"error":    "slow_down",
			"interval": int(auth.Interval / time.Second),
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "slow_down",
			Description: "Polling should continue, but the interval MUST be increased by 5 seconds for this and all subsequent requests.",
			Reference:   "RFC 8628 Section 3.5",
		})
		writeOAuth2Error(w, "slow_down", "The authorization request is still pending; increase the polling interval by 5 seconds", "")
		return
	case mockidp.DevicePollDenied:
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Poll Access Denied", map[string]interface{}{
			"error":       "access_denied",
			"status":      http.StatusBadRequest,
			"client_id":   client.ID,
			"device_code": deviceCode,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "access_denied",
			Description: "The authorization request was denied. A client that receives an error code other than authorization_pending or slow_down \"MUST stop polling and SHOULD react accordingly, for example, by displaying an error to the user\".",
			Reference:   "RFC 8628 Section 3.5",
		})
		writeOAuth2Error(w, "access_denied", "The authorization request was denied", "")
		return
	case mockidp.DevicePollExpired:
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Device Code Expired", map[string]interface{}{
			"error":       "expired_token",
			"status":      http.StatusBadRequest,
			"client_id":   client.ID,
			"device_code": deviceCode,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "expired_token",
			Description: "The device_code has expired and the device authorization session has concluded. \"The client MAY commence a new device authorization request but SHOULD wait for user interaction before restarting to avoid unnecessary polling.\" The authorization server reads the expiry from the device_code itself, so this is the answer after it has stopped holding the session.",
			Reference:   "RFC 8628 Section 3.5",
		})
		writeOAuth2Error(w, "expired_token", "The device_code has expired, and the device authorization session has concluded", "")
		return
	case mockidp.DevicePollUnknown:
		// A device_code this authorization server did not issue, one issued
		// to another client, or one whose tokens were already issued.
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Device Code Invalid", map[string]interface{}{
			"error":       "invalid_grant",
			"status":      http.StatusBadRequest,
			"client_id":   client.ID,
			"device_code": deviceCode,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "invalid_grant",
			Description: "\"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.\" The device_code was not issued by this authorization server, was issued to another client, or its tokens were already issued. The response does not say which.",
			Reference:   "RFC 6749 Section 5.2",
			Severity:    "warning",
		})
		writeOAuth2Error(w, "invalid_grant", "The provided device_code is invalid", "")
		return
	case mockidp.DevicePollAuthorized:
		// continue
	default:
		writeOAuth2Error(w, "invalid_grant", "The provided device_code is invalid", "")
		return
	}

	audience, audienceOK := p.tokenAudienceOrError(w, sessionID, r.PostForm["resource"], auth.Scope)
	if !audienceOK {
		return
	}
	bindRefresh := client.Public
	tokenResponse, err := p.issueTokens(auth.UserID, client.ID, auth.Scope, audience, dpopJKT, bindRefresh, nil)
	if err != nil {
		writeOAuth2ErrorStatus(w, http.StatusInternalServerError, "server_error", "Failed to issue tokens", "")
		return
	}

	p.emitEvent(sessionID, lookingglass.EventTypeTokenIssued, "Device Access Token Issued", map[string]interface{}{
		"client_id":     client.ID,
		"user_id":       auth.UserID,
		"scope":         auth.Scope,
		"token_type":    tokenResponse.TokenType,
		"expires_in":    tokenResponse.ExpiresIn,
		"dpop_bound":    dpopJKT != "",
		"refresh_bound": bindRefresh && dpopJKT != "",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Device Access Token Response",
		Description: "If the user has approved the grant, the token endpoint responds with a success response defined in RFC 6749 Section 5.1.",
		Reference:   "RFC 8628 Section 3.5",
	})
	writeJSON(w, http.StatusOK, tokenResponse)
}

// admitUserCodeAttempt applies the user_code rate limit of RFC 8628 Section 5.1
// before anything is read from, or said about, the user_code in a request. It
// reports false when the network the request came from has spent its attempts,
// after answering as RFC 6585 Section 4 describes: 429 with a page that says
// why ("The response representations SHOULD include details explaining the
// condition, and MAY include a Retry-After header indicating how long to wait
// before making a new request."). That page is written without the user_code,
// so it says nothing about whether the code exists.
func (p *Plugin) admitUserCodeAttempt(w http.ResponseWriter, r *http.Request, sessionID, userCode string) bool {
	retryAfter, admitted := p.mockIdP.AdmitUserCodeAttempt(clientaddr.Network(r), userCode, p.now())
	if admitted {
		return true
	}
	seconds := int((retryAfter + time.Second - 1) / time.Second)
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Device User Code Attempts Rate Limited", map[string]interface{}{
		"from":        "User Agent",
		"to":          "Authorization Server",
		"endpoint":    "/oauth2/device",
		"status":      http.StatusTooManyRequests,
		"retry_after": seconds,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeSecurityHint,
		Title:       "User Code Brute Forcing",
		Description: "The network this request came from has spent its attempts at a user_code that named no pending device authorization. Every attempt from it, a correct one included, is answered 429 until the oldest of them is as old as the lifetime of a user_code.",
		Reference:   "RFC 8628 Section 5.1",
		Severity:    "warning",
	})
	wait := strconv.Itoa((seconds+59)/60) + " minutes"
	if seconds <= 60 {
		wait = "1 minute"
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	p.writeDeviceVerificationPageStatus(w, http.StatusTooManyRequests, "", sessionID, "Too many user_code attempts from this network. Try again in "+wait+".")
	return false
}

func (p *Plugin) writeDeviceVerificationPage(w http.ResponseWriter, userCode, sessionID, errMsg string) {
	p.writeDeviceVerificationPageStatus(w, http.StatusOK, userCode, sessionID, errMsg)
}

func (p *Plugin) writeDeviceVerificationPageStatus(w http.ResponseWriter, status int, userCode, sessionID, errMsg string) {
	action := url.URL{Path: "/oauth2/device"}
	if sessionID != "" {
		action.RawQuery = url.Values{"lg_session": {sessionID}}.Encode()
	}
	type demoUser struct {
		Name     string
		Email    string
		Password string
	}
	users := make([]demoUser, 0, 3)
	for _, preset := range p.mockIdP.GetDemoUserPresets() {
		if preset.Credentials.Email == "" || preset.Credentials.Password == "" {
			continue
		}
		users = append(users, demoUser{
			Name:     preset.Name,
			Email:    preset.Credentials.Email,
			Password: preset.Credentials.Password,
		})
	}

	clientName := "this application"
	var scopes []string
	if peek := p.mockIdP.PeekDeviceAuthorizationByUserCode(userCode); peek != nil {
		if client, exists := p.mockIdP.GetClient(peek.ClientID); exists && client.Name != "" {
			clientName = client.Name
		}
		scopes = strings.Fields(peek.Scope)
	}

	p.endUserPages.WriteHeaders(w)
	w.WriteHeader(status)
	_ = deviceVerificationTmpl.Execute(w, struct {
		CSS         template.CSS
		Wordmark    template.HTML
		IconDanger  template.HTML
		IconWarning template.HTML
		UserCode    string
		FormAction  string
		Error       string
		ClientName  string
		Scopes      []string
		Users       []demoUser
	}{
		CSS:         gel.PageCSS(),
		Wordmark:    gel.Wordmark,
		IconDanger:  gel.IconDanger,
		IconWarning: gel.IconWarning,
		UserCode:    userCode,
		FormAction:  action.String(),
		Error:       errMsg,
		ClientName:  clientName,
		Scopes:      scopes,
		Users:       users,
	})
}

func (p *Plugin) writeDeviceVerificationResultPage(w http.ResponseWriter, approved bool, userCode string) {
	title := "Device denied"
	body := "You denied authorization. Return to the device; it will stop polling with access_denied."
	if approved {
		title = "Device approved"
		body = "Return to your device. It will finish polling the token endpoint and receive access tokens."
	}
	p.endUserPages.WriteHeaders(w)
	_ = deviceVerificationResultTmpl.Execute(w, struct {
		CSS         template.CSS
		Wordmark    template.HTML
		IconSuccess template.HTML
		IconDanger  template.HTML
		Title       string
		Body        string
		UserCode    string
		Approved    bool
	}{
		CSS:         gel.PageCSS(),
		Wordmark:    gel.Wordmark,
		IconSuccess: gel.IconSuccess,
		IconDanger:  gel.IconDanger,
		Title:       title,
		Body:        body,
		UserCode:    userCode,
		Approved:    approved,
	})
}

// deviceVerificationTmpl is the verification URI page: the sign-in page with
// the user_code field and a Deny button.
var deviceVerificationTmpl = template.Must(template.New("device-verify").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign in - ProtocolSoup</title>
<style>{{.CSS}}</style>
</head>
<body class="centered">
<main class="card">
  <header>
    <div class="brand">{{.Wordmark}}</div>
    <h1>Sign in</h1>
    <p class="badge protocol-oauth2">OAuth 2.0 Device Authorization</p>
  </header>

  <div class="subject">Signing in to <strong>{{.ClientName}}</strong> to authorize a device</div>

  <div class="notice status-warning">{{.IconWarning}}<span>RFC 8628 §5.4: you are authorizing a device. Confirm it is in your possession before signing in. Do not enter a user_code from email or a stranger.</span></div>

  {{if .Error}}<div class="notice status-danger" role="alert">{{.IconDanger}}<span>{{.Error}}</span></div>{{end}}

  <form method="POST" action="{{.FormAction}}">
    <label for="user_code">User code</label>
    <input type="text" id="user_code" name="user_code" class="user-code" value="{{.UserCode}}" autocomplete="off" required>
    <label for="email">Email</label>
    <input type="email" id="email" name="email" placeholder="alice@example.com" required>
    <label for="password">Password</label>
    <input type="password" id="password" name="password" placeholder="password" required>
    <button type="submit" name="decision" value="approve">Sign In</button>
    <button type="submit" name="decision" value="deny" class="quiet">Deny</button>
  </form>

  {{if .Users}}<div class="demo-users">
    <h2>Demo Users (click to autofill)</h2>
    {{range .Users}}<button type="button" class="demo-user" data-email="{{.Email}}" data-password="{{.Password}}"><span class="name">{{.Name}}</span><span class="email">{{.Email}}</span></button>
    {{end}}
  </div>{{end}}

  {{if .Scopes}}<p class="scopes">Requested scopes: {{range .Scopes}}<span>{{.}}</span>{{end}}</p>{{end}}
  <p class="note">Mock IdP: sign in with a demo user and never enter real credentials.</p>
</main>
<script>
document.querySelectorAll('.demo-user').forEach(function (button) {
  button.addEventListener('click', function () {
    document.getElementById('email').value = button.dataset.email || '';
    document.getElementById('password').value = button.dataset.password || '';
  });
});
</script>
</body>
</html>`))

// deviceVerificationResultTmpl tells the End-User what they decided and, when
// Looking Glass opened the page, tells its opener and closes.
var deviceVerificationResultTmpl = template.Must(template.New("device-result").Parse(`<!DOCTYPE html>
<html lang="en" data-approved="{{.Approved}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Title}} - ProtocolSoup</title>
<style>{{.CSS}}</style>
</head>
<body class="centered">
<main class="card">
  <header>
    <div class="brand">{{.Wordmark}}</div>
    <h1>{{.Title}}</h1>
    <p class="badge protocol-oauth2">OAuth 2.0 Device Authorization</p>
  </header>

  <div class="panel">
    {{if .Approved}}<p class="status status-success">{{.IconSuccess}}<span>Approved</span></p>
    {{else}}<p class="status status-danger">{{.IconDanger}}<span>Denied</span></p>
    {{end}}<p class="muted">{{.Body}}</p>
  </div>
  <p class="note">User code: <code>{{.UserCode}}</code></p>
</main>
<script>
(function () {
  var approved = document.documentElement.getAttribute('data-approved') === 'true';
  if (window.opener && window.opener !== window) {
    window.opener.postMessage(
      { type: 'oauth_device_complete', approved: approved },
      window.location.origin
    );
    window.setTimeout(function () { window.close(); }, 400);
  }
})();
</script>
</body>
</html>`))

func clientHasGrant(client *models.Client, grant string) bool {
	if client == nil {
		return false
	}
	for _, gt := range client.GrantTypes {
		if gt == grant {
			return true
		}
	}
	return false
}

// authenticateDeviceClient authenticates the client for the device
// authorization endpoint (RFC 8628 §3.1) and the device_code token grant.
// Confidential clients MUST authenticate. private_key_jwt is rejected for
// this grant, matching the authorization_code profile.
func (p *Plugin) authenticateDeviceClient(
	w http.ResponseWriter,
	r *http.Request,
	sessionID string,
	contextName string,
) (*models.Client, string, bool) {
	if r.PostForm.Has("client_assertion_type") || r.PostForm.Has("client_assertion") {
		p.rejectClientAssertionForUnsupportedGrant(w, r, sessionID, contextName)
		return nil, "", false
	}
	return p.authenticateTokenClient(w, r, sessionID)
}

func intersectClientScopes(client *models.Client, scope string) (string, bool) {
	if client == nil {
		return "", false
	}
	requestedScopes := strings.Fields(scope)
	if len(requestedScopes) == 0 {
		return strings.Join(client.Scopes, " "), true
	}
	allowed := make(map[string]bool, len(client.Scopes))
	for _, s := range client.Scopes {
		allowed[s] = true
	}
	var granted []string
	for _, s := range requestedScopes {
		if allowed[s] {
			granted = append(granted, s)
		}
	}
	if len(granted) == 0 {
		return "", false
	}
	return strings.Join(granted, " "), true
}

func (p *Plugin) grantedScopeOrError(
	w http.ResponseWriter,
	sessionID string,
	client *models.Client,
	scope string,
) (string, bool) {
	granted, ok := intersectClientScopes(client, scope)
	if !ok {
		allowed := []string{}
		if client != nil {
			allowed = client.Scopes
		}
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Invalid Scope", map[string]interface{}{
			"requested_scopes": strings.Fields(scope),
			"allowed_scopes":   allowed,
		})
		writeOAuth2Error(w, "invalid_scope", "None of the requested scopes are permitted for this client", "")
		return "", false
	}
	return granted, true
}
