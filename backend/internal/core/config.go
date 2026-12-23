package core

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
)

// Config holds the application configuration
type Config struct {
	// Environment (development, demo, production)
	Environment string
	// BuildCommit is the immutable source revision exposed by /health so
	// conformance evidence can be tied to the deployed candidate.
	BuildCommit string

	// Server listening address
	ListenAddr string

	// Base URL for constructing absolute URLs
	BaseURL string

	// Enable mock identity provider
	MockIdPEnabled bool

	// CORS allowed origins
	CORSOrigins []string

	// Enable debug logging
	Debug bool

	// Frontend runtime origin (for proxying web routes to Next.js server)
	FrontendOrigin string

	// Data directory for durable protocol state (issuer PKI, verifier sessions)
	DataDir string

	// OAuth2ReplayRedisURL is the shared Redis endpoint used to reserve
	// private_key_jwt assertion IDs atomically across processes.
	OAuth2ReplayRedisURL string

	// DPoPNonceRequired enables the RFC 9449 Section 8 server-provided
	// nonce challenge at authorization-server token endpoints (oauth2 and
	// oid4vci's own token endpoint). Off by default (RFC 9449 treats
	// nonces as optional hardening, not a baseline requirement).
	DPoPNonceRequired bool

	// DPoPResourceNonceRequired enables the same challenge, independently,
	// at oid4vci's resource-server endpoints (credential, nonce,
	// deferred_credential). Off by default.
	DPoPResourceNonceRequired bool

	// PaletteDBPath points at the prebuilt palette SQLite index. Empty
	// disables the palette query service (and the /api/palette/query route).
	PaletteDBPath string

	// ConformanceReportPath points at the report.json written by
	// cmd/conformance-report for this build. Empty or unreadable means
	// requirement pages render "Not evaluated for this build".
	ConformanceReportPath string

	// ConformanceArtefactsPath points at the artefacts.json written by
	// cmd/conformance-capture against this deployed build. Empty or
	// unreadable means requirement pages show no captured exchanges.
	ConformanceArtefactsPath string

	// ConformancePublishedExamplesPath points at the published-examples.json
	// written by cmd/conformance-capture -published-examples from the
	// deployment this build replaces. Empty or unreadable means an example
	// page has no value until this build's own capture publishes.
	ConformancePublishedExamplesPath string

	// KeyStorePath is the directory that persists OP signing keys and retired
	// public keys across restarts. Empty means ephemeral in-memory keys
	// (development only). A certified deployment MUST set this to a durable
	// path so issued tokens remain verifiable after a restart.
	KeyStorePath string

	// OIDC Dynamic Client Registration (open, ephemeral by default).
	OIDCDynamicRegistrationEnabled    bool
	OIDCDynamicRegistrationTTL        time.Duration
	OIDCDynamicRegistrationMaxClients int
	OIDCDynamicRegistrationRateLimit  int
	OIDCDynamicRegistrationRateWindow time.Duration
	// OIDCPairwiseSubjectSalt persists the secret used for OIDC pairwise
	// subject derivation across process restarts.
	OIDCPairwiseSubjectSalt string
	// OIDCKeyRotationToken enables bearer-protected OP signing-key rotation.
	OIDCKeyRotationToken string

	// ClientAddressHeader names the header the proxy in front of this service
	// writes the client's address in. Empty means X-Forwarded-For.
	ClientAddressHeader string
	// RateLimitExemptNetworks are the addresses and CIDR prefixes the
	// deployment's own services send their requests from. Requests from them
	// are not counted against a client's allowance.
	RateLimitExemptNetworks []string
	// ClientAddress tells clients apart as the two settings above say.
	// Bootstrap builds it; nil reads X-Forwarded-For and exempts no network.
	ClientAddress *clientaddr.Resolver
}

// LoadConfig loads configuration from environment variables with sensible defaults
func LoadConfig() *Config {
	cfg := &Config{
		Environment:                      getEnv("SHOWCASE_ENV", "development"),
		BuildCommit:                      getEnv("BUILD_COMMIT", ""),
		ListenAddr:                       getEnv("SHOWCASE_LISTEN_ADDR", ":8080"),
		BaseURL:                          getEnv("SHOWCASE_BASE_URL", "http://localhost:8080"),
		MockIdPEnabled:                   getEnvBool("SHOWCASE_MOCK_IDP", true),
		CORSOrigins:                      getEnvList("SHOWCASE_CORS_ORIGINS", []string{"http://localhost:3000", "http://localhost:5173"}),
		Debug:                            getEnvBool("SHOWCASE_DEBUG", false),
		FrontendOrigin:                   getEnv("SHOWCASE_FRONTEND_ORIGIN", ""),
		DataDir:                          getEnv("SHOWCASE_DATA_DIR", ""),
		OAuth2ReplayRedisURL:             getEnv("OAUTH2_REPLAY_REDIS_URL", ""),
		PaletteDBPath:                    getEnv("SHOWCASE_PALETTE_DB", ""),
		ConformanceReportPath:            getEnv("CONFORMANCE_REPORT", ""),
		ConformanceArtefactsPath:         getEnv("CONFORMANCE_ARTEFACTS", ""),
		ConformancePublishedExamplesPath: getEnv("CONFORMANCE_PUBLISHED_EXAMPLES", ""),
		KeyStorePath:                     getEnv("SHOWCASE_KEY_STORE_PATH", ""),

		DPoPNonceRequired:         getEnvBool("SHOWCASE_DPOP_NONCE_REQUIRED", false),
		DPoPResourceNonceRequired: getEnvBool("SHOWCASE_DPOP_RESOURCE_NONCE_REQUIRED", false),

		OIDCDynamicRegistrationEnabled:    getEnvBool("OIDC_DYNAMIC_REGISTRATION_ENABLED", true),
		OIDCDynamicRegistrationTTL:        getEnvDuration("OIDC_DYNAMIC_REGISTRATION_TTL", 2*time.Hour),
		OIDCDynamicRegistrationMaxClients: getEnvInt("OIDC_DYNAMIC_REGISTRATION_MAX_CLIENTS", 200),
		OIDCDynamicRegistrationRateLimit:  getEnvInt("OIDC_DYNAMIC_REGISTRATION_RATE_LIMIT", 30),
		OIDCDynamicRegistrationRateWindow: getEnvDuration("OIDC_DYNAMIC_REGISTRATION_RATE_WINDOW", time.Minute),
		OIDCPairwiseSubjectSalt:           getEnv("OIDC_PAIRWISE_SUBJECT_SALT", ""),
		OIDCKeyRotationToken:              getEnv("OIDC_KEY_ROTATION_TOKEN", ""),

		ClientAddressHeader:     getEnv("SHOWCASE_CLIENT_ADDRESS_HEADER", ""),
		RateLimitExemptNetworks: getEnvList("SHOWCASE_RATE_LIMIT_EXEMPT_NETWORKS", nil),
	}

	return cfg
}

// IsDevelopment returns true if running in development mode
func (c *Config) IsDevelopment() bool {
	return c.Environment == "development"
}

// IsDemo returns true if running in demo mode
func (c *Config) IsDemo() bool {
	return c.Environment == "demo"
}

// IsProduction returns true when SHOWCASE_ENV is production.
func (c *Config) IsProduction() bool {
	return c.Environment == "production"
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvBool(key string, defaultValue bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	return strings.ToLower(value) == "true" || value == "1"
}

func getEnvList(key string, defaultValue []string) []string {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	return strings.Split(value, ",")
}

func getEnvInt(key string, defaultValue int) int {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return defaultValue
	}
	return parsed
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return defaultValue
	}
	return parsed
}
