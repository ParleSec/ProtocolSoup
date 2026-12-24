package oauth2

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/go-chi/chi/v5"
)

// Plugin implements the OAuth 2.0 protocol plugin
type Plugin struct {
	*plugin.BasePlugin
	mockIdP               *mockidp.MockIdP
	keySet                *crypto.KeySet
	lookingGlass          *lookingglass.Engine
	baseURL               string
	clients               *clientaddr.Resolver
	endUserPages          EndUserPageGuard
	loginRequests         map[string]loginRequestInfo
	loginRequestsMu       sync.RWMutex
	loginRequestTTL       time.Duration
	clientKeyResolver     *clientJWKSResolver
	clientAssertionReplay clientAssertionReplayStore
	// dpopReplay tracks DPoP proof jti values (RFC 9449 Section 11.1),
	// scoped by jkt rather than by client -- a DPoP proof is bound to a
	// key, not a registered client. Distinct store instance and Redis key
	// prefix from clientAssertionReplay so the two replay spaces cannot
	// collide.
	dpopReplay dpop.ReplayStore
	// dpopNonceIssuer, when non-nil, puts the RFC 9449 Section 8
	// server-provided nonce challenge in force at the token endpoint. Nil
	// (the default) means no behavioural change from Phase 3 -- nonces are
	// opt-in hardening, enabled via PluginConfig.DPoPNonceRequired.
	dpopNonceIssuer *dpop.NonceIssuer
	// dpopRSNonceIssuer mirrors dpopNonceIssuer for the resource-server
	// role (/oauth2/resource), independent of the AS-role nonce space per
	// RFC 9449 Section 8.2 even though both roles are served by this same
	// plugin instance. Enabled via PluginConfig.DPoPResourceNonceRequired.
	dpopRSNonceIssuer *dpop.NonceIssuer
	now               func() time.Time
}

// NewPlugin creates a new OAuth 2.0 plugin
func NewPlugin() *Plugin {
	return &Plugin{
		BasePlugin: plugin.NewBasePlugin(plugin.PluginInfo{
			ID:          "oauth2",
			Name:        "OAuth 2.0",
			Version:     "1.0.0",
			Description: "OAuth 2.0 Authorization Framework implementation with PKCE support",
			Tags:        []string{"authorization", "tokens", "pkce"},
			RFCs:        []string{"RFC 6749", "RFC 7523", "RFC 7636", "RFC 7009", "RFC 7662", "RFC 8414", "RFC 8628", "RFC 9449", "RFC 9700"},
		}),
		loginRequests:         make(map[string]loginRequestInfo),
		loginRequestTTL:       10 * time.Minute,
		clientKeyResolver:     newClientJWKSResolver(),
		clientAssertionReplay: newMemoryClientAssertionReplayStore(),
		dpopReplay:            dpop.NewMemoryReplayStore(),
		now:                   time.Now,
	}
}

// Initialize initializes the plugin
func (p *Plugin) Initialize(ctx context.Context, config plugin.PluginConfig) error {
	p.SetConfig(config)
	p.baseURL = config.BaseURL
	p.clients = config.ClientAddress
	p.endUserPages.ServedFrom(config.BaseURL)

	if idp, ok := config.MockIdP.(*mockidp.MockIdP); ok {
		p.mockIdP = idp
	}

	if ks, ok := config.KeySet.(*crypto.KeySet); ok {
		p.keySet = ks
	}

	if lg, ok := config.LookingGlass.(*lookingglass.Engine); ok {
		p.lookingGlass = lg
	}

	if config.OAuth2ReplayRedisURL != "" {
		store, err := newRedisClientAssertionReplayStore(
			ctx,
			config.OAuth2ReplayRedisURL,
			config.Environment == "production",
		)
		if err != nil {
			return err
		}
		if p.clientAssertionReplay != nil {
			_ = p.clientAssertionReplay.Close()
		}
		p.clientAssertionReplay = store

		dpopStore, err := dpop.NewRedisReplayStore(
			ctx,
			config.OAuth2ReplayRedisURL,
			config.Environment == "production",
		)
		if err != nil {
			return err
		}
		if p.dpopReplay != nil {
			_ = p.dpopReplay.Close()
		}
		p.dpopReplay = dpopStore
	} else {
		environment := strings.ToLower(strings.TrimSpace(config.Environment))
		if environment != "" && environment != "development" && environment != "test" {
			return errors.New("OAUTH2_REPLAY_REDIS_URL is required outside development and tests")
		}
	}

	if config.DPoPNonceRequired {
		p.dpopNonceIssuer = dpop.NewNonceIssuer(5 * time.Minute)
	}
	if config.DPoPResourceNonceRequired {
		p.dpopRSNonceIssuer = dpop.NewNonceIssuer(5 * time.Minute)
	}

	go p.cleanupLoginRequests()

	return nil
}

// Shutdown shuts down the plugin
func (p *Plugin) Shutdown(ctx context.Context) error {
	var err error
	if p.clientAssertionReplay != nil {
		err = p.clientAssertionReplay.Close()
	}
	if p.dpopReplay != nil {
		if closeErr := p.dpopReplay.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}
	return err
}

// RegisterRoutes registers the plugin's HTTP routes
func (p *Plugin) RegisterRoutes(router chi.Router) {
	// Authorization endpoint
	router.Get("/authorize", p.handleAuthorize)
	router.Post("/authorize", p.handleAuthorizeSubmit)

	// Token endpoint
	router.Post("/token", p.handleToken)

	// Token introspection (RFC 7662)
	router.Post("/introspect", p.handleIntrospect)

	// Token revocation (RFC 7009)
	router.Post("/revoke", p.handleRevoke)

	// Protected resource (demonstrates the RS leg of RFC 9449 Section 7 --
	// Bearer for an unbound token, DPoP <token> + a proof carrying ath for
	// a bound one)
	router.Get("/resource", p.handleProtectedResource)

	// Demo/utility endpoints
	router.Get("/demo/users", p.handleListUsers)
	router.Get("/demo/clients", p.handleListClients)
	router.Post("/demo/clients/machine-client-pkjwt/jwks", p.handleRegisterPrivateKeyJWTClientJWKS)
	router.Post("/demo/caep/revoke-subject", p.handleCAEPRevokeSubject)

	// RFC 8628 Device Authorization Grant
	router.Post("/device/authorize", p.handleDeviceAuthorize)
	router.Get("/device", p.handleDeviceVerification)
	router.Post("/device", p.handleDeviceVerificationSubmit)
}

// authorizationServerMetadataPath is where RFC 8414 Section 3 places the
// metadata of the issuer {origin}/oauth2: "at a path formed by inserting a
// well-known URI string into the authorization server's issuer identifier
// between the host component and the path component, if any".
const authorizationServerMetadataPath = "/.well-known/oauth-authorization-server/oauth2"

// RegisterOriginRoutes publishes the Authorization Server Metadata at that
// path and at no other. /oauth2/.well-known/oauth-authorization-server is not
// a path Section 3 forms from any issuer identifier, and the bare well-known
// path belongs to the origin issuer, whose metadata this is not (Section 3.3).
func (p *Plugin) RegisterOriginRoutes(router chi.Router) {
	router.Get(authorizationServerMetadataPath, p.handleAuthorizationServerMetadata)
}

// GetInspectors returns the protocol's inspectors
func (p *Plugin) GetInspectors() []plugin.Inspector {
	return []plugin.Inspector{
		{
			ID:          "oauth2-token",
			Name:        "OAuth 2.0 Token Inspector",
			Description: "Decode and analyze OAuth 2.0 access, refresh, and client assertion tokens",
			Type:        "token",
		},
		{
			ID:          "oauth2-request",
			Name:        "OAuth 2.0 Request Inspector",
			Description: "Analyze authorization and token requests",
			Type:        "request",
		},
	}
}

// GetFlowDefinitions returns the protocol's flow definitions
func (p *Plugin) GetFlowDefinitions() []plugin.FlowDefinition {
	return []plugin.FlowDefinition{
		{
			ID:          "authorization_code",
			Name:        "Authorization Code Flow",
			Description: "The standard OAuth 2.0 flow for server-side applications with a confidential client (RFC 6749 §4.1). The authorization code is exchanged server-to-server, keeping access tokens away from the browser.",
			Executable:  true,
			Category:    "authorization",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Authorization Request",
					Description: "Client redirects user's browser to the Authorization Server's /authorize endpoint. The state parameter MUST be included to prevent CSRF attacks (RFC 6749 §10.12).",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "redirect",
					Parameters: map[string]string{
						"response_type": "code (REQUIRED - indicates Authorization Code flow)",
						"client_id":     "Client identifier issued during registration (REQUIRED)",
						"redirect_uri":  "URI to return user after authorization (REQUIRED)",
						"scope":         "Space-delimited list of requested permissions",
						"state":         "Opaque value for CSRF protection (REQUIRED for security)",
					},
					Security: []string{
						"State parameter prevents CSRF attacks - must be cryptographically random",
						"Redirect URI must exactly match pre-registered URI",
						"HTTPS required in production to protect authorization code in transit",
					},
				},
				{
					Order:       2,
					Name:        "User Authentication",
					Description: "Authorization Server authenticates the resource owner (user) via login form. This step is handled entirely by the Authorization Server - the Client never sees user credentials.",
					From:        "User",
					To:          "Authorization Server",
					Type:        "internal",
					Parameters: map[string]string{
						"credentials": "Username/password or SSO (never exposed to Client)",
					},
					Security: []string{
						"Client application NEVER handles user credentials",
						"Authentication method is determined by Authorization Server policy",
					},
				},
				{
					Order:       3,
					Name:        "User Consent",
					Description: "Authorization Server establishes whether the resource owner grants the Client's request (RFC 6749 §4.1, step B). This server shows no separate consent screen: the sign-in page of the previous step names the client and lists the requested scopes, and signing in approves them. The page has no control for refusing the request.",
					From:        "User",
					To:          "Authorization Server",
					Type:        "internal",
					Parameters: map[string]string{
						"scopes":      "Requested scope values, listed on the sign-in page",
						"client_info": "Client name, shown on the sign-in page",
					},
					Security: []string{
						"User must understand what access they are granting",
						"Scope should follow principle of least privilege",
					},
				},
				{
					Order:       4,
					Name:        "Authorization Code Response",
					Description: "Authorization Server redirects user back to Client's redirect_uri with a short-lived authorization code (RFC 6749 §4.1.2; FAPI2 SP Final §5.3.2.1 caps lifetime at 60 seconds). The code is single-use.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "redirect",
					Parameters: map[string]string{
						"code":  "Single-use authorization code (short-lived, ≤60s)",
						"state": "MUST match the original state value exactly",
					},
					Security: []string{
						"Code is transmitted via browser redirect (front-channel) - keep it short-lived",
						"State mismatch indicates CSRF attack - abort flow immediately",
						"Code can only be used once - replay attacks are prevented",
					},
				},
				{
					Order:       5,
					Name:        "Token Exchange Request",
					Description: "Client's backend server exchanges the authorization code for tokens via direct HTTPS request to the token endpoint (RFC 6749 §4.1.3). This is a back-channel request - browser is not involved.",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":    "authorization_code (REQUIRED)",
						"code":          "The authorization code received (REQUIRED)",
						"redirect_uri":  "Must match original authorization request (REQUIRED)",
						"client_id":     "Client identifier (REQUIRED)",
						"client_secret": "Client secret for confidential clients (REQUIRED)",
					},
					Security: []string{
						"MUST use HTTPS - tokens are highly sensitive",
						"Content-Type MUST be application/x-www-form-urlencoded (RFC 6749 §4.1.3)",
						"Client authentication via client_secret or client_secret_basic header",
						"Back-channel request keeps tokens away from browser",
					},
				},
				{
					Order:       6,
					Name:        "Token Response",
					Description: "Authorization Server validates the code, client credentials, and redirect_uri, then issues tokens (RFC 6749 §4.1.4). Access token is used for API calls; refresh token for renewal without user interaction.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"access_token":  "Bearer token for API authorization (REQUIRED)",
						"token_type":    "Bearer (REQUIRED)",
						"expires_in":    "Token lifetime in seconds (RECOMMENDED)",
						"refresh_token": "For obtaining new access tokens (OPTIONAL)",
						"scope":         "Granted scopes if different from requested (OPTIONAL)",
					},
					Security: []string{
						"Store tokens securely - never in localStorage or client-side code",
						"Access tokens should be short-lived (1 hour typical)",
						"Refresh tokens require secure server-side storage",
					},
				},
				{
					Order:       7,
					Name:        "API Request with Token",
					Description: "Client includes the access token in API requests to the Resource Server using the Authorization header with Bearer scheme (RFC 6750 §2.1).",
					From:        "Client",
					To:          "Resource Server",
					Type:        "request",
					Parameters: map[string]string{
						"Authorization": "Bearer {access_token}",
					},
					Security: []string{
						"Always use HTTPS when transmitting access tokens",
						"Never include tokens in URL query parameters",
					},
				},
				{
					Order:       8,
					Name:        "Protected Resource Response",
					Description: "Resource Server validates the access token and returns the requested data. A JWT access token is validated locally as RFC 9068 Section 4 lists: typ header, iss, aud, signature and exp.",
					From:        "Resource Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"data": "Requested protected resource",
					},
					Security: []string{
						"Resource Server MUST validate token before returning data",
						"Check token expiration, scope, and audience claims",
						"Return 401 Unauthorized for invalid/expired tokens",
					},
				},
			},
		},
		{
			ID:          "authorization_code_pkce",
			Name:        "Authorization Code + PKCE",
			Description: "OAuth 2.0 Authorization Code flow with Proof Key for Code Exchange (RFC 7636). PKCE protects public clients (SPAs, mobile apps) that cannot securely store a client secret. It prevents authorization code interception attacks even if the code is stolen.",
			Executable:  true,
			Category:    "authorization",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Generate PKCE Parameters",
					Description: "Client generates a cryptographically random code_verifier, then derives the code_challenge using SHA-256 (RFC 7636 §4.1). The verifier is stored securely; only the challenge is sent to the Authorization Server.",
					From:        "Client",
					To:          "Client",
					Type:        "internal",
					Parameters: map[string]string{
						"code_verifier":         "Cryptographic random string (43-128 chars, [A-Za-z0-9-._~])",
						"code_challenge":        "BASE64URL(SHA256(code_verifier)) = exactly 43 characters",
						"code_challenge_method": "S256 (REQUIRED - SHA-256 hash, never use 'plain')",
					},
					Security: []string{
						"code_verifier MUST be 43-128 characters (RFC 7636 §4.1)",
						"Only characters [A-Za-z0-9-._~] allowed in verifier",
						"Use cryptographically secure random generator",
						"Store verifier securely until token exchange completes",
					},
				},
				{
					Order:       2,
					Name:        "Authorization Request with Challenge",
					Description: "Client redirects user to Authorization Server with the code_challenge (never the verifier). The challenge binds this authorization request to the specific client instance that generated the verifier.",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "redirect",
					Parameters: map[string]string{
						"response_type":         "code (REQUIRED)",
						"client_id":             "Client identifier (REQUIRED)",
						"redirect_uri":          "Callback URI (REQUIRED)",
						"code_challenge":        "BASE64URL(SHA256(verifier)) - 43 chars (REQUIRED)",
						"code_challenge_method": "S256 (REQUIRED - always use SHA-256)",
						"state":                 "CSRF protection token (REQUIRED)",
						"scope":                 "Requested permissions",
					},
					Security: []string{
						"NEVER send code_verifier to authorization endpoint",
						"code_challenge binds the request to your specific client instance",
						"S256 method is required - plain method is vulnerable",
					},
				},
				{
					Order:       3,
					Name:        "User Authentication & Consent",
					Description: "User authenticates with the Authorization Server and grants permission. Client never sees user credentials. Authorization Server stores the code_challenge for later verification.",
					From:        "User",
					To:          "Authorization Server",
					Type:        "internal",
					Parameters: map[string]string{
						"authentication": "User credentials (never exposed to client)",
						"consent":        "User grants or denies requested scopes",
					},
					Security: []string{
						"Authorization Server stores code_challenge with the authorization code",
					},
				},
				{
					Order:       4,
					Name:        "Authorization Code Response",
					Description: "Authorization Server redirects back to client with authorization code. The code is bound to the code_challenge that was submitted - only the holder of the original verifier can exchange it.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "redirect",
					Parameters: map[string]string{
						"code":  "Single-use authorization code (bound to challenge)",
						"state": "MUST match original state value",
					},
					Security: []string{
						"Even if code is intercepted, attacker cannot exchange it without verifier",
						"Verify state parameter before proceeding",
					},
				},
				{
					Order:       5,
					Name:        "Token Exchange with Verifier",
					Description: "Client exchanges authorization code with the original code_verifier as proof of possession (RFC 7636 §4.5). The server hashes the verifier and compares to stored challenge.",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":    "authorization_code (REQUIRED)",
						"code":          "The authorization code (REQUIRED)",
						"redirect_uri":  "Must match original request (REQUIRED)",
						"client_id":     "Client identifier (REQUIRED)",
						"code_verifier": "Original random string 43-128 chars (REQUIRED)",
					},
					Security: []string{
						"Server computes SHA256(code_verifier) and compares to stored challenge",
						"Mismatch proves the requester is not the original client",
						"No client_secret needed - PKCE provides client authentication",
					},
				},
				{
					Order:       6,
					Name:        "Token Response",
					Description: "After verifying the code_verifier matches the stored code_challenge, the Authorization Server issues tokens. This completes the PKCE flow with proof of client identity.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"access_token":  "Bearer token for API access (REQUIRED)",
						"token_type":    "Bearer (REQUIRED)",
						"expires_in":    "Token lifetime in seconds (RECOMMENDED)",
						"refresh_token": "For token renewal (OPTIONAL)",
					},
					Security: []string{
						"Tokens are only issued after successful PKCE verification",
						"Store access token securely",
						"Clear verifier from memory after successful exchange",
					},
				},
			},
		},
		{
			ID:          "client_credentials",
			Name:        "Client Credentials Grant",
			Description: "Machine-to-machine (M2M) authentication for confidential clients (RFC 6749 §4.4). Client authentication (client_secret_basic or RFC 7523 private_key_jwt) and access-token protection (Bearer or RFC 9449 DPoP) are independent choices exposed in one executable flow.",
			Executable:  true,
			Category:    "authorization",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Prepare Token Request",
					Description: "The client selects client_secret_basic or private_key_jwt authentication. When DPoP protection is selected independently, it also generates a client-held ES256 key and signs a fresh proof JWT for the token endpoint (RFC 9449 §4.2).",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":            "client_credentials (REQUIRED)",
						"client_id":             "Client identifier (REQUIRED)",
						"client_secret":         "Client secret when client_secret_basic is selected",
						"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer when private_key_jwt is selected",
						"client_assertion":      "Signed JWT when private_key_jwt is selected (RFC 7523 §2.2)",
						"DPoP":                  "Valid DPoP proof JWT when sender-constrained access-token protection is selected (RFC 9449 §5)",
						"scope":                 "Requested permissions (OPTIONAL)",
					},
					Security: []string{
						"ONLY for confidential clients (server-side) - never SPAs/mobile",
						"Shared secrets belong in environment variables or a vault",
						"private_key_jwt private keys remain client-held; only signed assertions cross the boundary",
						"The DPoP key is separate from client authentication and binds the issued token, not the client identity",
						"Assertions are single-use and expire within 300 seconds",
						"DPoP proof jti values are single-use and replay protected",
						"Content-Type MUST be application/x-www-form-urlencoded",
					},
				},
				{
					Order:       2,
					Name:        "Access Token Response",
					Description: "After authenticating the client, the Authorization Server returns a Bearer token when no DPoP proof was requested, or binds the token to the proof key via cnf.jkt and returns token_type=DPoP (RFC 9449 §5). No refresh token is issued.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"access_token": "JWT access token; includes cnf.jkt when DPoP protection was selected",
						"token_type":   "Bearer without DPoP, or DPoP when the token is sender-constrained",
						"expires_in":   "Token lifetime in seconds (RECOMMENDED)",
						"scope":        "Granted scopes if different from requested",
					},
					Security: []string{
						"No refresh token issued - client can re-request with credentials",
						"Token represents client identity, not a user",
						"A client that requires DPoP discards a response whose token_type is not DPoP",
						"Implement token caching to avoid excessive token requests",
					},
				},
				{
					Order:       3,
					Name:        "API Request",
					Description: "The client calls GET /oauth2/resource, a real protected resource. A Bearer token is presented normally. A DPoP-bound token instead uses Authorization: DPoP and a fresh proof carrying ath for this request (RFC 9449 §7).",
					From:        "Client",
					To:          "Resource Server",
					Type:        "request",
					Parameters: map[string]string{
						"Authorization": "Bearer {access_token}, or DPoP {access_token} for a bound token",
						"DPoP":          "Fresh proof with ath when the access token is DPoP-bound",
					},
					Security: []string{
						"Resource Server validates token before processing request",
						"A resource server MUST reject a DPoP-bound token without a matching proof",
						"Check 'sub' claim identifies the client, not a user",
					},
				},
			},
		},
		{
			ID:          "implicit",
			Name:        "Implicit Grant (Legacy)",
			Description: "RFC 6749 §4.2 returns an access token in the redirect fragment for a public client. No refresh token is issued. RFC 9700 §2.1.2 says clients SHOULD NOT use this grant; prefer authorization code + PKCE. Kept so the contrast is visible.",
			Executable:  true,
			Category:    "authorization",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Authorization Request",
					Description: "The client redirects the browser to /oauth2/authorize with response_type=token (RFC 6749 §4.2.1). Public clients with more than one registered redirect URI must send redirect_uri.",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "redirect",
					Parameters: map[string]string{
						"response_type": "token (REQUIRED)",
						"client_id":     "Public client identifier (REQUIRED)",
						"redirect_uri":  "Exact registered redirect URI (REQUIRED when several are registered)",
						"scope":         "Space-delimited requested scopes (OPTIONAL)",
						"state":         "Opaque CSRF value (RECOMMENDED)",
					},
					Security: []string{
						"RFC 9700 §2.1.2: clients SHOULD NOT use the implicit grant",
						"The access token will be exposed to the browser, history, and possibly the referrer",
						"There is no authorization code and PKCE does not apply",
					},
				},
				{
					Order:       2,
					Name:        "User Authentication",
					Description: "The authorization server authenticates the resource owner. The client never sees the password.",
					From:        "User",
					To:          "Authorization Server",
					Type:        "internal",
					Parameters: map[string]string{
						"credentials": "Collected by the authorization server",
					},
					Security: []string{
						"Confidential clients receive unauthorized_client",
						"A missing or invalid client_id or redirect_uri is not redirected",
					},
				},
				{
					Order:       3,
					Name:        "Fragment Token Response",
					Description: "The authorization server redirects to the client with access_token and token_type in the URI fragment (RFC 6749 §4.2.2). expires_in and scope are included. state is echoed when the request sent it. iss is included when the server advertises RFC 9207.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "redirect",
					Parameters: map[string]string{
						"access_token": "Bearer access token (REQUIRED, fragment)",
						"token_type":   "Bearer (REQUIRED)",
						"expires_in":   "Lifetime in seconds (RECOMMENDED)",
						"scope":        "Granted scope",
						"state":        "Echoed when present on the request",
					},
					Security: []string{
						"The authorization server MUST NOT issue a refresh token",
						"The token is not placed in the query string",
						"Errors other than an invalid client or redirect URI are also returned in the fragment",
					},
				},
			},
		},
		{
			ID:          "device_code",
			Name:        "Device Authorization Grant",
			Description: "RFC 8628 grant for input-constrained devices (TVs, CLI tools, consoles). The device displays a user_code; the person authorizes on a second device with a browser. Still the correct grant for that constraint; native apps with a browser should use authorization code + PKCE (RFC 8252).",
			Executable:  true,
			Category:    "authorization",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Device Authorization Request",
					Description: "The device POSTs to the device authorization endpoint with client_id and optional scope. Confidential clients MUST authenticate; public clients identify themselves with client_id.",
					From:        "Device Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"client_id": "Client identifier (REQUIRED for public clients)",
						"scope":     "Requested scopes (OPTIONAL)",
					},
					Security: []string{
						"TLS is required on every device request (RFC 8628 §3.1)",
						"Parameters MUST NOT be included more than once",
						"Do not start this request automatically on app launch (RFC 8628 §3.1 SHOULD)",
					},
				},
				{
					Order:       2,
					Name:        "Device Authorization Response",
					Description: "The authorization server returns device_code, user_code, verification_uri, expires_in, and optional interval / verification_uri_complete.",
					From:        "Authorization Server",
					To:          "Device Client",
					Type:        "response",
					Parameters: map[string]string{
						"device_code":               "High-entropy device verification code (REQUIRED)",
						"user_code":                 "Short end-user code (REQUIRED)",
						"verification_uri":          "URI the person types on a second device (REQUIRED)",
						"verification_uri_complete": "Optional URI that already includes user_code",
						"expires_in":                "Lifetime of both codes in seconds (REQUIRED)",
						"interval":                  "Minimum seconds between token polls (OPTIONAL, default 5)",
					},
					Security: []string{
						"device_code MUST have high entropy (RFC 8628 §5.2)",
						"user_code uses an unambiguous alphabet and is rate-limited (RFC 8628 §5.1, §6.1)",
						"Do not display device_code to the end user (RFC 8628 §3.3)",
					},
				},
				{
					Order:       3,
					Name:        "User Interaction",
					Description: "The person visits verification_uri, authenticates, enters user_code, and approves or denies. Confirm the device is in their possession (RFC 8628 §5.4).",
					From:        "End User",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"user_code": "Code displayed on the device",
					},
					Security: []string{
						"Authorization servers MUST implement this user-interaction sequence (RFC 8628 §3.3)",
						"Phishing mitigation: tell the user they are authorizing a device",
					},
				},
				{
					Order:       4,
					Name:        "Device Access Token Request",
					Description: "The device polls POST /token with grant_type=urn:ietf:params:oauth:grant-type:device_code until the user finishes, the code expires, or another error occurs.",
					From:        "Device Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":  "urn:ietf:params:oauth:grant-type:device_code (REQUIRED)",
						"device_code": "The device_code from step 2 (REQUIRED)",
						"client_id":   "REQUIRED if the client is not authenticating",
					},
					Security: []string{
						"Wait at least interval seconds between polls; honor slow_down (+5 seconds)",
						"Stop polling on any error other than authorization_pending and slow_down",
					},
				},
			},
		},
		{
			ID:          "refresh_token",
			Name:        "Refresh Token Flow",
			Description: "Obtain new access tokens without user interaction using a refresh token (RFC 6749 §6). Refresh tokens are long-lived credentials that allow the client to maintain access after the access token expires.",
			Executable:  true,
			Category:    "token-management",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Refresh Token Request",
					Description: "When the access token expires or is about to expire, the client sends the refresh token to obtain a new access token. This happens without user involvement.",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":    "refresh_token (REQUIRED)",
						"refresh_token": "The refresh token (REQUIRED)",
						"scope":         "Requested scopes (OPTIONAL - same or subset of original)",
						"client_id":     "Client identifier (REQUIRED for public clients)",
						"client_secret": "Client secret (REQUIRED for confidential clients)",
					},
					Security: []string{
						"Refresh tokens are highly sensitive - store securely (encrypted, server-side)",
						"Never expose refresh tokens to client-side JavaScript",
						"Consider refresh token rotation (new refresh token each use)",
					},
				},
				{
					Order:       2,
					Name:        "New Token Response",
					Description: "Authorization Server validates the refresh token and issues new tokens. Many implementations use refresh token rotation - issuing a new refresh token and invalidating the old one.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"access_token":  "New access token (REQUIRED)",
						"token_type":    "Bearer (REQUIRED)",
						"expires_in":    "Token lifetime in seconds (RECOMMENDED)",
						"refresh_token": "New refresh token (OPTIONAL - rotation)",
					},
					Security: []string{
						"Refresh token rotation prevents token replay attacks",
						"If rotation enabled, old refresh token is invalidated",
						"Detect and revoke all tokens if refresh token reuse detected",
					},
				},
			},
		},
		{
			ID:          "token_introspection",
			Name:        "Token Introspection (RFC 7662)",
			Description: "Allows a Resource Server to query the Authorization Server about the current state of an access token. Returns metadata including whether the token is active, its scopes, subject, and expiration. Essential for opaque tokens and revocation checking.",
			Executable:  true,
			Category:    "token-management",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Introspection Request",
					Description: "The caller sends the token to the Authorization Server's introspection endpoint and authenticates with its client password, preferably over HTTP Basic. The caller is a resource server, or the confidential client the token was issued to. A public client cannot authenticate, so it is refused (RFC 7662 Section 2.1, RFC 6749 Section 2.3).",
					From:        "Resource Server",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"token":           "The token to introspect (REQUIRED)",
						"token_type_hint": "access_token or refresh_token (OPTIONAL - advisory)",
						"Authorization":   "Basic credentials of the caller: client_id and client_secret (RFC 6749 Section 2.3.1)",
					},
					Security: []string{
						"The endpoint MUST require some form of authorization (RFC 7662 Section 2.1); here that is client authentication with a client password",
						"A public client is refused with invalid_client: its client_id alone identifies no one (RFC 6749 Section 2.3)",
						"Invalid client credentials are answered with 401 and WWW-Authenticate (RFC 7662 Section 2.3, RFC 6749 Section 5.2)",
						"token_type_hint is advisory - server may check both types",
						"Content-Type MUST be application/x-www-form-urlencoded",
					},
				},
				{
					Order:       2,
					Name:        "Token Validation",
					Description: "Authorization Server validates the token: checks signature (if JWT), expiration, and whether it has been revoked. It then decides whether this caller may learn about the token: only the client the token was issued to, or a resource server the token's aud names (RFC 7662 Section 4).",
					From:        "Authorization Server",
					To:          "Authorization Server",
					Type:        "internal",
					Parameters: map[string]string{
						"signature":  "Verify JWT signature using the authorization server's public key",
						"expiration": "Check exp claim against current time",
						"revocation": "Check if token is in revocation blacklist",
						"caller":     "Compare the authenticated caller with the token's client_id and aud",
					},
				},
				{
					Order:       3,
					Name:        "Introspection Response",
					Description: "Authorization Server returns token metadata. The 'active' field indicates if the token is currently valid. Revoked tokens return active=false.",
					From:        "Authorization Server",
					To:          "Resource Server",
					Type:        "response",
					Parameters: map[string]string{
						"active":    "Boolean - false if expired, revoked, invalid, or not for this caller (REQUIRED)",
						"scope":     "Space-separated list of scopes",
						"client_id": "Client that requested the token",
						"username":  "Resource owner (if applicable)",
						"exp":       "Expiration timestamp",
						"iat":       "Issued-at timestamp",
						"sub":       "Subject identifier",
						"aud":       "Protected resource the token is for",
						"iss":       "Token issuer",
					},
					Security: []string{
						"active=false for expired, revoked, or invalid tokens",
						"active=false, with no other member, for a caller that is neither the token's client nor a resource server its aud names (RFC 7662 Sections 2.2 and 4)",
						"Introspection is authoritative for token status",
					},
				},
			},
		},
		{
			ID:          "token_revocation",
			Name:        "Token Revocation (RFC 7009)",
			Description: "Invalidate access or refresh tokens before their natural expiration. Essential for logout flows and security incident response. Supports both access and refresh token revocation.",
			Executable:  true,
			Category:    "token-management",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Revocation Request",
					Description: "The client the token was issued to sends it to the revocation endpoint. A confidential client authenticates with its client password, preferably over HTTP Basic, or with a private_key_jwt assertion when it registered a key; a public client sends client_id. The server finds the token whatever token_type_hint says (RFC 7009 Section 2.1).",
					From:        "Client",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"token":                 "The token to revoke (REQUIRED)",
						"token_type_hint":       "refresh_token or access_token (OPTIONAL - advisory)",
						"Authorization":         "Basic client_id:client_secret (confidential client)",
						"client_id":             "Client identifier (public client, or a confidential client that sends client_secret in the body)",
						"client_secret":         "Client secret in the body (NOT RECOMMENDED, RFC 6749 Section 2.3.1)",
						"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer (private_key_jwt client)",
						"client_assertion":      "Signed JWT whose aud identifies the authorization server (RFC 7523 Section 2.2)",
					},
					Security: []string{
						"The server verifies the token was issued to the client making the request; another client is refused and the token stays valid (RFC 7009 Section 2.1)",
						"RFC 7009 names no error code for that refusal; this server answers invalid_grant, the RFC 6749 Section 5.2 code whose definition names a refresh token that was issued to another client",
						"A client assertion is single-use and is validated as at the token endpoint; an invalid one is answered with invalid_client (RFC 7523 Section 3.2)",
						"The server searches all its token types when the hint does not locate the token",
						"Client authentication required for confidential clients; a failed authentication with an Authorization header is answered with 401 and a WWW-Authenticate challenge for Basic and for the scheme the client used (RFC 6749 Section 5.2)",
						"Content-Type MUST be application/x-www-form-urlencoded",
					},
				},
				{
					Order:       2,
					Name:        "Revocation Response",
					Description: "The server answers 200 when the token was revoked and when the client submitted an invalid token (RFC 7009 Section 2.2). A token issued to another client, and a JWT that is neither a refresh token nor an access token, is not revoked and is answered with an error.",
					From:        "Authorization Server",
					To:          "Client",
					Type:        "response",
					Parameters: map[string]string{
						"status": "200 OK for a revoked token and for an invalid token (RFC 7009 Section 2.2)",
						"body":   "Empty on 200",
						"error":  "invalid_grant with 400 when the token was not issued to the client making the request; unsupported_token_type with 400 for a JWT that is neither a refresh token nor an access token, such as an ID Token (RFC 7009 Section 2.2.1); invalid_client when client authentication failed",
					},
					Security: []string{
						"After a 200 the client must not use the token again",
						"Introspection will return active=false for revoked tokens",
						"Revoking a refresh token also revokes the access tokens of the same authorization grant (RFC 7009 Section 2.1)",
					},
				},
			},
		},
	}
}

// GetDemoScenarios returns the protocol's demo scenarios
func (p *Plugin) GetDemoScenarios() []plugin.DemoScenario {
	return []plugin.DemoScenario{
		{
			ID:          "auth_code_flow",
			Name:        "Authorization Code Flow Demo",
			Description: "Interactive demonstration of the OAuth 2.0 authorization code flow",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Start Authorization", Description: "Initiate the authorization request", Auto: true},
				{Order: 2, Name: "Authenticate User", Description: "Login as a demo user", Auto: false},
				{Order: 3, Name: "Receive Authorization Code", Description: "Handle the callback with code", Auto: true},
				{Order: 4, Name: "Exchange Code for Tokens", Description: "Request tokens from token endpoint", Auto: true},
				{Order: 5, Name: "Inspect Tokens", Description: "Examine the issued tokens", Auto: false},
			},
		},
		{
			ID:          "pkce_flow",
			Name:        "PKCE Flow Demo",
			Description: "Authorization code flow with PKCE for public clients",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Generate PKCE Challenge", Description: "Create code_verifier and code_challenge", Auto: true},
				{Order: 2, Name: "Start Authorization", Description: "Include code_challenge in request", Auto: true},
				{Order: 3, Name: "Authenticate User", Description: "Login as a demo user", Auto: false},
				{Order: 4, Name: "Exchange with Verifier", Description: "Include code_verifier in token request", Auto: true},
				{Order: 5, Name: "Verify PKCE", Description: "See PKCE validation in action", Auto: true},
			},
		},
		{
			ID:          "client_credentials_flow",
			Name:        "Client Credentials Demo",
			Description: "Machine-to-machine authentication",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Request Token", Description: "Authenticate with client credentials", Auto: true},
				{Order: 2, Name: "Inspect Token", Description: "Examine the access token", Auto: false},
			},
		},
		{
			ID:          "token_refresh",
			Name:        "Token Refresh Demo",
			Description: "Demonstrate refresh token usage and rotation",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Obtain Initial Tokens", Description: "Get access and refresh tokens", Auto: true},
				{Order: 2, Name: "Wait for Expiry", Description: "Simulate token expiration", Auto: true},
				{Order: 3, Name: "Refresh Token", Description: "Use refresh token to get new access token", Auto: true},
				{Order: 4, Name: "Verify Rotation", Description: "See that refresh token was rotated", Auto: true},
			},
		},
		{
			ID:          "implicit_flow",
			Name:        "Implicit Grant Demo",
			Description: "RFC 6749 §4.2 educational contrast: public client receives an access token in the fragment and no refresh token. RFC 9700 §2.1.2 says clients SHOULD NOT use this grant.",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Start Authorization", Description: "Redirect with response_type=token", Auto: true},
				{Order: 2, Name: "Authenticate User", Description: "Sign in as a demo user", Auto: false},
				{Order: 3, Name: "Read Fragment", Description: "Access token arrives in the redirect fragment; no token-endpoint exchange", Auto: true},
			},
		},
		{
			ID:          "device_code_flow",
			Name:        "Device Authorization Demo",
			Description: "RFC 8628 grant: device displays a user_code, person authorizes on a second device, device polls for tokens",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Request Device Codes", Description: "POST /oauth2/device/authorize", Auto: true},
				{Order: 2, Name: "Authorize on Second Device", Description: "Sign in at the verification URI (Mock IdP sign-in window) and enter user_code", Auto: false},
				{Order: 3, Name: "Poll Token Endpoint", Description: "Honor authorization_pending and slow_down", Auto: true},
			},
		},
	}
}

// MockIdP returns the mock identity provider
func (p *Plugin) MockIdP() *mockidp.MockIdP {
	return p.mockIdP
}

// KeySet returns the crypto key set
func (p *Plugin) KeySet() *crypto.KeySet {
	return p.keySet
}

// LookingGlass returns the looking glass engine
func (p *Plugin) LookingGlass() *lookingglass.Engine {
	return p.lookingGlass
}

// BaseURL returns the base URL
func (p *Plugin) BaseURL() string {
	return p.baseURL
}
