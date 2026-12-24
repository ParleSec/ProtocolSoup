package idp

import (
	"html/template"
	"net/http"

	"github.com/ParleSec/ProtocolSoup/internal/gel"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/saml/binding"
)

// loginPageTemplate is the sign-in page. It shares the GEL stylesheet and the
// layout of the OAuth 2.0 and OpenID Connect sign-in pages: a centred card
// with the wordmark and the protocol badge, the relying party being signed in
// to, email and password, Cancel, and the demo users to autofill.
var loginPageTemplate = template.Must(template.New("login").Parse(`<!DOCTYPE html>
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
    <p class="badge protocol-saml">SAML 2.0</p>
  </header>

  <div class="subject">
    Signing in to <strong>{{.SP}}</strong>
    {{if .RequestID}}<span class="detail">AuthnRequest {{.RequestID}}{{if .ForceAuthn}} &middot; ForceAuthn{{end}}</span>
    {{else}}<span class="detail">IdP-initiated: unsolicited Response, no AuthnRequest</span>{{end}}
  </div>

  {{if .Error}}<div class="notice status-danger" role="alert">{{.IconDanger}}<span>{{.Error}}</span></div>{{end}}

  <form method="POST" action="{{.Action}}" autocomplete="off">
    <label for="email">Email</label>
    <input type="email" id="email" name="email" placeholder="alice@example.com" required autocomplete="username">
    <label for="password">Password</label>
    <input type="password" id="password" name="password" placeholder="password" required autocomplete="current-password">
    <button type="submit" name="user_action" value="login">Sign In with SAML</button>
  </form>
  <form method="POST" action="{{.Action}}">
    <button type="submit" name="user_action" value="cancel" formnovalidate class="quiet">Cancel</button>
  </form>

  {{if .Users}}<div class="demo-users">
    <h2>Demo Users (click to autofill)</h2>
    {{range .Users}}<button type="button" class="demo-user" data-email="{{.Email}}" data-password="{{.Password}}">
      <span class="name">{{.Name}}</span><span class="email">{{.Email}}</span>
    </button>
    {{end}}
  </div>{{end}}

  <p class="note">Mock IdP: sign in with a demo user and never enter real credentials. After you sign in, later SAML logins reuse this IdP session until you log out.</p>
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

func (idp *IdentityProvider) showLoginPage(w http.ResponseWriter, r *http.Request, login *PendingLogin, status int, errorMessage string) {
	http.SetCookie(w, &http.Cookie{
		Name: loginCookieName, Value: login.ID, Path: loginCookiePath,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	type demoUser struct{ Name, Email, Password string }
	var users []demoUser
	for _, preset := range idp.cfg.Users.GetDemoUserPresets() {
		if preset.Credentials.Email == "" || preset.Credentials.Password == "" {
			continue
		}
		users = append(users, demoUser{Name: preset.Name, Email: preset.Credentials.Email, Password: preset.Credentials.Password})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = loginPageTemplate.Execute(w, map[string]interface{}{
		"CSS":        gel.PageCSS(),
		"Wordmark":   gel.Wordmark,
		"IconDanger": gel.IconDanger,
		"SP":         idp.cfg.SPEntityID,
		"RequestID":  login.RequestID,
		"ForceAuthn": login.ForceAuthn,
		"Error":      errorMessage,
		"Action":     binding.WithSession(r, idp.cfg.LoginURL),
		"Users":      users,
	})
}
