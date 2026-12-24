package plugin

import (
	"context"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/go-chi/chi/v5"
)

// ProtocolPlugin defines the interface that all protocol plugins must implement
type ProtocolPlugin interface {
	// Info returns metadata about the plugin
	Info() PluginInfo

	// Lifecycle management
	Initialize(ctx context.Context, config PluginConfig) error
	Shutdown(ctx context.Context) error

	// HTTP routing - plugin registers its own routes
	RegisterRoutes(router chi.Router)

	// Looking Glass integration
	GetInspectors() []Inspector
	GetFlowDefinitions() []FlowDefinition

	// Demo capabilities
	GetDemoScenarios() []DemoScenario
}

// OriginPublisher is implemented by a plugin whose specification places a
// document at a path of the origin: a well-known URI (RFC 8615) formed from
// an identifier of the plugin, such as its issuer. RegisterRoutes is mounted
// under /{plugin id} and so cannot publish one.
//
// The server calls RegisterOriginRoutes after Initialize, with a router whose
// paths are the origin's. The plugin registers each document for GET at the
// one path its specification forms. The server answers HEAD there as well,
// 405 to every other method, and serves none of these routes under the
// plugin's mount.
type OriginPublisher interface {
	RegisterOriginRoutes(router chi.Router)
}

// PluginInfo contains metadata about a protocol plugin
type PluginInfo struct {
	ID          string   `json:"id"`          // Unique identifier (e.g., "oauth2", "oidc")
	Name        string   `json:"name"`        // Display name (e.g., "OAuth 2.0")
	Version     string   `json:"version"`     // Plugin version
	Description string   `json:"description"` // Brief description
	Tags        []string `json:"tags"`        // Categorization tags
	RFCs        []string `json:"rfcs"`        // Related RFC numbers
}

// PluginConfig provides configuration to plugins during initialization
type PluginConfig struct {
	Environment          string   // Runtime environment (development, demo, production)
	BaseURL              string   // Base URL of the server
	DataDir              string   // Optional durable state directory shared across plugins
	OAuth2ReplayRedisURL string   // Shared private_key_jwt replay store
	CORSOrigins          []string // Browser origins permitted to call this deployment

	// DPoPNonceRequired enables the RFC 9449 Section 8 server-provided
	// nonce challenge at authorization-server token endpoints (oauth2's
	// /oauth2/token and oid4vci's own /oid4vci/token). Off by default:
	// requiring a nonce unconditionally would break every existing DPoP
	// client and interop counterparty, so this is opt-in hardening, not a
	// baseline requirement.
	DPoPNonceRequired bool
	// DPoPResourceNonceRequired enables the same challenge, independently,
	// at resource-server endpoints that accept DPoP-bound access tokens
	// (oid4vci's credential, nonce, and deferred_credential endpoints).
	// RFC 9449 Section 8.2 requires the AS and RS nonce spaces be
	// independent even when they are the same plugin instance, so this is
	// deliberately a separate switch from DPoPNonceRequired.
	DPoPResourceNonceRequired bool

	KeySet       interface{} // Crypto key set
	MockIdP      interface{} // Mock identity provider
	LookingGlass interface{} // Looking glass engine

	// ClientAddress tells this deployment's clients apart, for the places that
	// count requests per client. Nil reads X-Forwarded-For.
	ClientAddress *clientaddr.Resolver

	// OIDC Dynamic Client Registration controls (RFC 7591 / OIDCR).
	OIDCDynamicRegistrationEnabled    bool
	OIDCDynamicRegistrationTTL        time.Duration
	OIDCDynamicRegistrationMaxClients int
	OIDCDynamicRegistrationRateLimit  int
	OIDCDynamicRegistrationRateWindow time.Duration
	OIDCPairwiseSubjectSalt           string
	// OIDCKeyRotationToken protects POST /oidc/admin/rotate-keys. Empty disables.
	OIDCKeyRotationToken string
}

// Inspector defines a protocol-specific inspection capability
type Inspector struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Type        string `json:"type"` // "token", "request", "response", "flow"
}

// FlowDefinition describes a protocol flow for visualization
type FlowDefinition struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Steps       []FlowStep `json:"steps"`
	Executable  bool       `json:"executable"`         // Whether this flow can be executed in Looking Glass
	Category    string     `json:"category,omitempty"` // "workload-api", "admin", "infrastructure"
}

// FlowStep represents a single step in a protocol flow
type FlowStep struct {
	Order       int               `json:"order"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	From        string            `json:"from"` // Actor/component sending
	To          string            `json:"to"`   // Actor/component receiving
	Type        string            `json:"type"` // "request", "response", "internal"
	Parameters  map[string]string `json:"parameters,omitempty"`
	Security    []string          `json:"security,omitempty"` // Security considerations
}

// DemoScenario defines a runnable demonstration
type DemoScenario struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Steps       []DemoStep        `json:"steps"`
	Config      map[string]string `json:"config,omitempty"`
}

// DemoStep represents a step in a demo scenario
type DemoStep struct {
	Order       int    `json:"order"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Endpoint    string `json:"endpoint,omitempty"`
	Method      string `json:"method,omitempty"`
	Auto        bool   `json:"auto"` // Auto-execute or wait for user
}

// BasePlugin provides common functionality for plugins
type BasePlugin struct {
	info   PluginInfo
	config PluginConfig
}

// NewBasePlugin creates a new base plugin with the given info
func NewBasePlugin(info PluginInfo) *BasePlugin {
	return &BasePlugin{info: info}
}

// Info returns the plugin information
func (p *BasePlugin) Info() PluginInfo {
	return p.info
}

// SetConfig stores the plugin configuration
func (p *BasePlugin) SetConfig(config PluginConfig) {
	p.config = config
}

// Config returns the plugin configuration
func (p *BasePlugin) Config() PluginConfig {
	return p.config
}
