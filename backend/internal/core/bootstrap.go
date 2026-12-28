package core

import (
	"fmt"
	"log"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/palette"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// BootstrapOptions controls which shared dependencies are initialized.
type BootstrapOptions struct {
	EnableKeySet       bool
	EnableMockIdP      bool
	EnableLookingGlass bool
	EnablePalette      bool
	// EnableConformance loads the requirement catalogue the MCP server and
	// the /api/conformance routes read.
	EnableConformance bool
}

// BootstrapResult holds initialized dependencies and plugin config.
type BootstrapResult struct {
	Config       *Config
	KeySet       *crypto.KeySet
	MockIdP      *mockidp.MockIdP
	LookingGlass *lookingglass.Engine
	Palette      *palette.Service
	Conformance  *conformance.Catalogue
	PluginConfig plugin.PluginConfig
}

// Bootstrap initializes shared dependencies based on options.
func Bootstrap(opts BootstrapOptions) (*BootstrapResult, error) {
	cfg := LoadConfig()
	if err := validateProductionBaseURL(cfg); err != nil {
		return nil, err
	}
	if err := validateProductionKeyStorage(cfg, opts.EnableKeySet); err != nil {
		return nil, err
	}
	clients, err := clientaddr.NewResolver(cfg.ClientAddressHeader, cfg.RateLimitExemptNetworks)
	if err != nil {
		return nil, fmt.Errorf("SHOWCASE_RATE_LIMIT_EXEMPT_NETWORKS: %w", err)
	}
	cfg.ClientAddress = clients
	log.Printf("Client addresses are read from %s when a request arrives from a private or loopback address; %d own-service networks are not rate limited",
		clients.Header(), len(cfg.RateLimitExemptNetworks))

	var keySet *crypto.KeySet
	if opts.EnableKeySet {
		// Persist keys under KeyStorePath when configured so signing keys and
		// their kids survive restarts. An empty path yields ephemeral in-memory
		// keys for development.
		ks, err := crypto.LoadOrCreateKeySet(cfg.KeyStorePath)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize key set: %w", err)
		}
		keySet = ks
		if cfg.KeyStorePath == "" {
			log.Println("Cryptographic keys initialized (ephemeral, in-memory)")
		} else {
			log.Printf("Cryptographic keys initialized (persistent store at %s)", cfg.KeyStorePath)
		}
	}

	var idp *mockidp.MockIdP
	if opts.EnableMockIdP {
		if keySet == nil {
			return nil, fmt.Errorf("mock IdP requires keyset")
		}
		idp = mockidp.NewMockIdP(keySet)
		idp.SetIssuer(cfg.BaseURL)
		log.Printf("Mock Identity Provider initialized with issuer: %s", cfg.BaseURL)
	}

	var lg *lookingglass.Engine
	if opts.EnableLookingGlass {
		lg = lookingglass.NewEngine()
		log.Println("Looking Glass engine initialized")
	}

	var paletteSvc *palette.Service
	if opts.EnablePalette {
		if cfg.PaletteDBPath == "" {
			if cfg.IsProduction() {
				return nil, fmt.Errorf("SHOWCASE_PALETTE_DB is required in production")
			}
			log.Println("Palette service disabled: SHOWCASE_PALETTE_DB is empty")
		} else {
			svc, err := palette.NewService(cfg.PaletteDBPath)
			if err != nil {
				if cfg.IsProduction() {
					return nil, fmt.Errorf("load palette index at %s: %w", cfg.PaletteDBPath, err)
				}
				log.Printf("Palette service disabled: %v", err)
			} else {
				paletteSvc = svc
				stats := svc.Stats()
				log.Printf("Palette service initialized from %s (%d artefacts, index v%s)",
					cfg.PaletteDBPath, stats.ArtefactCount, stats.IndexVersion)
			}
		}
	}

	var catalogue *conformance.Catalogue
	if opts.EnableConformance {
		catalogue = loadConformanceCatalogue(cfg, paletteSvc)
	}

	pluginConfig := plugin.PluginConfig{
		Environment:                       cfg.Environment,
		BaseURL:                           cfg.BaseURL,
		DataDir:                           cfg.DataDir,
		OAuth2ReplayRedisURL:              cfg.OAuth2ReplayRedisURL,
		CORSOrigins:                       cfg.CORSOrigins,
		DPoPNonceRequired:                 cfg.DPoPNonceRequired,
		DPoPResourceNonceRequired:         cfg.DPoPResourceNonceRequired,
		KeySet:                            keySet,
		LookingGlass:                      lg,
		OIDCDynamicRegistrationEnabled:    cfg.OIDCDynamicRegistrationEnabled,
		OIDCDynamicRegistrationTTL:        cfg.OIDCDynamicRegistrationTTL,
		OIDCDynamicRegistrationMaxClients: cfg.OIDCDynamicRegistrationMaxClients,
		OIDCDynamicRegistrationRateLimit:  cfg.OIDCDynamicRegistrationRateLimit,
		OIDCDynamicRegistrationRateWindow: cfg.OIDCDynamicRegistrationRateWindow,
		OIDCPairwiseSubjectSalt:           cfg.OIDCPairwiseSubjectSalt,
		OIDCKeyRotationToken:              cfg.OIDCKeyRotationToken,
		ClientAddress:                     clients,
	}
	// MockIdP is an interface field: a nil *mockidp.MockIdP stored in it would
	// still satisfy a plugin's type assertion, and the plugin would call
	// methods on nil. It is set only when the authorization server runs here.
	if idp != nil {
		pluginConfig.MockIdP = idp
	}

	return &BootstrapResult{
		Config:       cfg,
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: lg,
		Palette:      paletteSvc,
		Conformance:  catalogue,
		PluginConfig: pluginConfig,
	}, nil
}

// loadConformanceCatalogue builds the requirement catalogue from the embedded
// registry and, when configured and readable, the build's conformance
// report. A missing or unusable report is logged once and never blocks
// boot: pages then render "Not evaluated for this build".
//
// The palette service supplies requirement explainers (spec-assertion
// artefacts). When the palette is disabled no requirement has an explainer,
// so none is indexable.
func loadConformanceCatalogue(cfg *Config, explainers *palette.Service) *conformance.Catalogue {
	registry, err := conformance.Embedded()
	if err != nil {
		log.Printf("Conformance catalogue disabled: embedded registry invalid: %v", err)
		return nil
	}

	var report *conformance.Report
	if cfg.ConformanceReportPath == "" {
		log.Println("Conformance report not configured (CONFORMANCE_REPORT); requirement pages will show no verdicts")
	} else if loaded, err := conformance.LoadReport(cfg.ConformanceReportPath); err != nil {
		log.Printf("Conformance report unavailable at %s: %v; requirement pages will show no verdicts", cfg.ConformanceReportPath, err)
	} else {
		report = loaded
	}

	// A nil *palette.Service must become a nil interface, not an interface
	// holding a nil pointer, or the catalogue would call through it.
	var source conformance.ExplainerSource
	if explainers != nil {
		source = explainers
	}
	catalogue := conformance.NewCatalogue(registry, report, cfg.BuildCommit, source)
	if report != nil && !catalogue.ReportValid() {
		log.Printf("Conformance report at %s does not match this build (report commit %q, dirty=%t, BUILD_COMMIT %q); requirement pages will show no verdicts",
			cfg.ConformanceReportPath, report.Commit, report.Dirty, cfg.BuildCommit)
	}
	if cfg.ConformanceArtefactsPath != "" {
		if set, err := conformance.LoadArtefacts(cfg.ConformanceArtefactsPath); err != nil {
			log.Printf("Conformance artefacts unavailable at %s: %v; requirement pages will show no captured exchanges", cfg.ConformanceArtefactsPath, err)
		} else {
			catalogue.SetArtefacts(set)
			if !catalogue.ArtefactsValid() {
				log.Printf("Conformance artefacts at %s were captured from commit %q, not BUILD_COMMIT %q; requirement pages will show no captured exchanges",
					cfg.ConformanceArtefactsPath, set.Commit, cfg.BuildCommit)
			}
		}
	}
	if cfg.ConformancePublishedExamplesPath != "" {
		if set, err := conformance.LoadPublishedExamples(cfg.ConformancePublishedExamplesPath); err != nil {
			log.Printf("Published examples unavailable at %s: %v; an example page will show no value until this build's own capture publishes", cfg.ConformancePublishedExamplesPath, err)
		} else {
			for _, reason := range catalogue.SetPublishedExamples(set) {
				log.Printf("Published example from %s left out: %s", set.Source, reason)
			}
		}
	}
	return catalogue
}

func validateProductionKeyStorage(cfg *Config, enabled bool) error {
	if cfg != nil && enabled && cfg.IsProduction() && strings.TrimSpace(cfg.KeyStorePath) == "" {
		return fmt.Errorf("SHOWCASE_KEY_STORE_PATH is required in production when signing keys are enabled")
	}
	return nil
}

func validateProductionBaseURL(cfg *Config) error {
	if cfg == nil || !cfg.IsProduction() {
		return nil
	}
	parsed, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return fmt.Errorf("invalid SHOWCASE_BASE_URL: %w", err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("SHOWCASE_BASE_URL must be a pathless HTTPS origin in production")
	}
	return nil
}
