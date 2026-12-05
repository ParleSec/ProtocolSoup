package conformance_test

import (
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/agentauth"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/mcp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/saml"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/scim"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/spiffe"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/ssf"
)

// TestLookingGlassFlowsAreExecutable keeps the registry's flow references in
// step with the plugins: every looking_glass on a requirement or an example
// names a flow its plugin registers as executable in Looking Glass, and sets
// only the selectors that flow reads.
func TestLookingGlassFlowsAreExecutable(t *testing.T) {
	registry, err := conformance.Embedded()
	if err != nil {
		t.Fatalf("embedded registry: %v", err)
	}

	oauth2Plugin := oauth2.NewPlugin()
	plugins := []plugin.ProtocolPlugin{
		oauth2Plugin, oidc.NewPlugin(oauth2Plugin), agentauth.NewPlugin(), oid4vci.NewPlugin(), oid4vp.NewPlugin(),
		saml.NewPlugin(), spiffe.NewPlugin(), scim.NewPlugin(), ssf.NewPlugin(), mcp.NewPlugin(),
	}
	executable := map[string]bool{}
	for _, p := range plugins {
		for _, flow := range p.GetFlowDefinitions() {
			if flow.Executable {
				executable[p.Info().ID+"/"+flow.ID] = true
			}
		}
	}

	linked := 0
	check := func(owner string, flow conformance.LookingGlassFlow) {
		if flow.Protocol == "" {
			return
		}
		linked++
		if !executable[flow.Protocol+"/"+flow.Flow] {
			t.Errorf("%s: looking_glass names %s/%s, which no plugin registers as an executable flow", owner, flow.Protocol, flow.Flow)
		}
		// The frontend reads token_mode for Client Credentials only, and
		// credential_format and haip for OID4VCI and OID4VP only.
		if flow.TokenMode != "" && (flow.Protocol != "oauth2" || flow.Flow != "client_credentials") {
			t.Errorf("%s: looking_glass token_mode applies to oauth2/client_credentials only", owner)
		}
		credentialFlow := flow.Protocol == "oid4vci" || flow.Protocol == "oid4vp"
		if (flow.CredentialFormat != "" || flow.HAIP) && !credentialFlow {
			t.Errorf("%s: looking_glass credential_format and haip apply to oid4vci and oid4vp flows only", owner)
		}
	}
	for _, requirement := range registry.Requirements {
		check(requirement.ID, requirement.LookingGlass)
	}
	for _, example := range registry.Examples {
		check("example "+example.ID, example.LookingGlass)
	}
	if linked == 0 {
		t.Fatal("no requirement or example names a Looking Glass flow")
	}
}
