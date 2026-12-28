package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/core"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/agentauth"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/mcp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/saml"
)

func main() {
	bootstrap, err := core.Bootstrap(core.BootstrapOptions{
		EnableKeySet:       true,
		EnableMockIdP:      true,
		EnableLookingGlass: true,
		// The palette index supplies the requirement explainers the
		// conformance catalogue serves. POST /api/palette/query is not
		// mounted here: the gateway answers it.
		EnablePalette:     true,
		EnableConformance: true,
	})
	if err != nil {
		log.Fatalf("Failed to bootstrap federation service: %v", err)
	}

	registry := plugin.NewRegistry()
	pluginConfig := bootstrap.PluginConfig

	oauth2Plugin := oauth2.NewPlugin()
	if err := registry.Register(oauth2Plugin); err != nil {
		log.Fatalf("Failed to register OAuth 2.0 plugin: %v", err)
	}

	oidcPlugin := oidc.NewPlugin(oauth2Plugin)
	if err := registry.Register(oidcPlugin); err != nil {
		log.Fatalf("Failed to register OIDC plugin: %v", err)
	}

	// The agentic registration server signs with the Mock IdP's key set, and
	// the OpenID Provider advertises its endpoints in the agent_auth block of
	// the origin's RFC 8414 metadata, so it runs beside the provider.
	agentAuthPlugin := agentauth.NewPlugin()
	if err := registry.Register(agentAuthPlugin); err != nil {
		log.Fatalf("Failed to register agentic registration plugin: %v", err)
	}
	oidcPlugin.SetAgentAuthProvider(agentAuthPlugin)

	oid4vciPlugin := oid4vci.NewPlugin()
	if err := registry.Register(oid4vciPlugin); err != nil {
		log.Fatalf("Failed to register OID4VCI plugin: %v", err)
	}

	oid4vpPlugin := oid4vp.NewPlugin()
	if err := registry.Register(oid4vpPlugin); err != nil {
		log.Fatalf("Failed to register OID4VP plugin: %v", err)
	}

	samlPlugin := saml.NewPlugin()
	if err := registry.Register(samlPlugin); err != nil {
		log.Fatalf("Failed to register SAML plugin: %v", err)
	}

	// The remote MCP server runs here because decode_jwt checks a token
	// against the Mock IdP's key set. Its catalog tools describe the whole
	// deployment, and this registry holds only this service's protocols, so
	// behind a gateway they read the gateway's list of every service's.
	mcpPlugin := mcp.NewPlugin()
	if err := registry.Register(mcpPlugin); err != nil {
		log.Fatalf("Failed to register MCP plugin: %v", err)
	}
	mcpPlugin.SetRegistry(registry)
	mcpPlugin.SetCatalogue(bootstrap.Conformance)
	if gatewayURL := strings.TrimSpace(os.Getenv("GATEWAY_SERVICE_URL")); gatewayURL != "" {
		if err := mcpPlugin.SetGateway(gatewayURL); err != nil {
			log.Fatalf("Invalid GATEWAY_SERVICE_URL: %v", err)
		}
		log.Printf("MCP catalog tools read the protocol list of the gateway at %s", gatewayURL)
	} else {
		log.Println("GATEWAY_SERVICE_URL is not set; MCP catalog tools list the protocols of this service only")
	}

	ctx := context.Background()
	if err := registry.InitializeAll(ctx, pluginConfig); err != nil {
		log.Fatalf("Failed to initialize plugins: %v", err)
	}
	log.Printf("Initialized %d protocol plugins", len(registry.List()))

	server := core.NewServer(bootstrap.Config, registry, bootstrap.LookingGlass, bootstrap.KeySet).
		WithConformance(bootstrap.Conformance)
	httpServer := &http.Server{
		Addr:         bootstrap.Config.ListenAddr,
		Handler:      server.Router(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("Federation service starting on %s", bootstrap.Config.ListenAddr)
		log.Printf("API available at %s/api", bootstrap.Config.BaseURL)
		if bootstrap.LookingGlass != nil {
			log.Printf("Looking Glass WebSocket at %s/ws/lookingglass", bootstrap.Config.BaseURL)
		}
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down federation service...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := registry.ShutdownAll(shutdownCtx); err != nil {
		log.Printf("Plugin shutdown error: %v", err)
	}

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	log.Println("Federation service exited gracefully")
}
