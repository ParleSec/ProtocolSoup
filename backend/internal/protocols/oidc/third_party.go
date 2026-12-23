package oidc

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/gel"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// handleThirdPartyInitiate is a ProtocolSoup demonstration initiator. It is not
// a standardized OpenID Provider endpoint. OIDC Core §4 places initiate_login_uri
// on the RP; this handler redirects the browser to that registered RP URI with
// the required iss parameter and optional login_hint / target_link_uri.
func (p *Plugin) handleThirdPartyInitiate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Invalid form encoding")
		return
	}

	clientID := strings.TrimSpace(r.Form.Get("client_id"))
	loginHint := strings.TrimSpace(r.Form.Get("login_hint"))
	targetLinkURI := strings.TrimSpace(r.Form.Get("target_link_uri"))
	sessionID := p.getSessionFromRequest(r)

	if clientID == "" {
		p.writeThirdPartyInitiatePage(w, http.StatusOK, "", "")
		return
	}

	client, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		p.writeThirdPartyInitiatePage(w, http.StatusBadRequest, clientID, "Unknown client_id")
		return
	}
	initiateURI := strings.TrimSpace(client.InitiateLoginURI)
	if initiateURI == "" {
		p.writeThirdPartyInitiatePage(w, http.StatusBadRequest, clientID, "Client has no registered initiate_login_uri")
		return
	}
	if err := validateHTTPSURL(initiateURI, "initiate_login_uri"); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_client", "Registered initiate_login_uri must use https")
		return
	}

	issuer := strings.TrimRight(p.mockIdP.GetIssuer(), "/")
	if !strings.HasPrefix(strings.ToLower(issuer), "https://") {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Issuer must use the https scheme for third-party initiation (OIDC Core 1.0 Section 4)")
		return
	}

	dest, err := url.Parse(initiateURI)
	if err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_client", "Registered initiate_login_uri is invalid")
		return
	}
	q := dest.Query()
	q.Set("iss", issuer)
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	if targetLinkURI != "" {
		q.Set("target_link_uri", targetLinkURI)
	}
	dest.RawQuery = q.Encode()

	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Third-Party Login Initiation", map[string]interface{}{
		"client_id":          clientID,
		"initiate_login_uri": initiateURI,
		"iss":                issuer,
		"login_hint":         loginHint,
		"target_link_uri":    targetLinkURI,
		"redirect_to":        dest.String(),
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Initiating Login from a Third Party",
		Description: "The initiator redirects the User Agent to the RP's registered initiate_login_uri with iss (REQUIRED) and optional login_hint / target_link_uri. The RP then builds an Authentication Request to this OP.",
		Reference:   "OpenID Connect Core 1.0 Section 4",
	})

	http.Redirect(w, r, dest.String(), http.StatusFound)
}

// writeThirdPartyInitiatePage shows the initiator's form. html/template
// escapes the client_id it repeats and the reason it gives. The page is shown
// to the End-User, so it takes the headers every such page takes.
func (p *Plugin) writeThirdPartyInitiatePage(w http.ResponseWriter, status int, clientID, reason string) {
	p.endUserPages.WriteHeaders(w)
	w.WriteHeader(status)
	_ = thirdPartyInitiatePageTemplate.Execute(w, struct {
		CSS        template.CSS
		Wordmark   template.HTML
		IconDanger template.HTML
		ClientID   string
		Error      string
	}{CSS: gel.PageCSS(), Wordmark: gel.Wordmark, IconDanger: gel.IconDanger, ClientID: clientID, Error: reason})
}

var thirdPartyInitiatePageTemplate = template.Must(template.New("third_party_initiate").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Third-Party Login Initiator - ProtocolSoup</title>
<style>{{.CSS}}</style>
</head>
<body class="centered">
<main class="card">
  <header>
    <div class="brand">{{.Wordmark}}</div>
    <h1>Third-Party Login Initiator</h1>
    <p class="badge protocol-oidc">OpenID Connect</p>
  </header>

  <p class="lede">This ProtocolSoup page demonstrates OIDC Core §4 by redirecting to a registered RP <code>initiate_login_uri</code>. It is not itself a standardized OP endpoint.</p>

  {{if .Error}}<div class="notice status-danger" role="alert">{{.IconDanger}}<span>{{.Error}}</span></div>{{end}}

  <form method="GET" action="/oidc/third-party/initiate">
    <label for="client_id">client_id</label>
    <input id="client_id" name="client_id" value="{{.ClientID}}" required>
    <label for="login_hint">login_hint (optional)</label>
    <input id="login_hint" name="login_hint">
    <label for="target_link_uri">target_link_uri (optional)</label>
    <input id="target_link_uri" name="target_link_uri">
    <button type="submit">Initiate login at RP</button>
  </form>
</main>
</body>
</html>`))
