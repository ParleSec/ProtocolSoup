package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// catalog is what the catalog tools read: the protocols this deployment
// serves at its origin and the flows each one declares. It is the catalog
// GET /api/protocols and GET /api/protocols/{id}/flows answer with there, so
// an agent is told what the site tells a browser.
type catalog interface {
	// protocols lists the protocols the deployment serves. r is the tool
	// call being answered.
	protocols(r *http.Request) ([]plugin.PluginInfo, error)
	// flows returns the flow definitions of one protocol, and false when the
	// deployment serves no protocol with that id.
	flows(r *http.Request, id string) ([]plugin.FlowDefinition, bool, error)
}

// registryCatalog is the catalog of a deployment whose protocols all run in
// this process: the plugin registry.
type registryCatalog struct {
	registry *plugin.Registry
}

func (c registryCatalog) protocols(*http.Request) ([]plugin.PluginInfo, error) {
	registered := c.registry.List()
	infos := make([]plugin.PluginInfo, 0, len(registered))
	for _, protocol := range registered {
		infos = append(infos, protocol.Info())
	}
	return infos, nil
}

func (c registryCatalog) flows(_ *http.Request, id string) ([]plugin.FlowDefinition, bool, error) {
	protocol, ok := c.registry.Get(id)
	if !ok {
		return nil, false, nil
	}
	return protocol.GetFlowDefinitions(), true, nil
}

// maxCatalogBytes bounds a catalog response read from the gateway.
const maxCatalogBytes = 4 << 20

// gatewayCatalog is the catalog of a deployment that runs as split services
// behind a gateway. The registry of this process holds only the protocols
// this service runs. The gateway lists the protocols of every service it
// routes to, which is the list the origin serves, so the list is read from
// the gateway and a flow of another service's protocol is read through it.
type gatewayCatalog struct {
	local   registryCatalog
	gateway *url.URL
	client  *http.Client
}

func newGatewayCatalog(local registryCatalog, gateway *url.URL) gatewayCatalog {
	return gatewayCatalog{
		local:   local,
		gateway: gateway,
		client: &http.Client{
			Timeout: 5 * time.Second,
			// The gateway answers these paths itself or from the service it
			// routes them to. A redirect is not an answer, and is not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c gatewayCatalog) protocols(r *http.Request) ([]plugin.PluginInfo, error) {
	var listed struct {
		Protocols []plugin.PluginInfo `json:"protocols"`
	}
	status, err := c.get(r, &listed, "api", "protocols")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the protocol catalog is not available: the gateway answered %d", status)
	}
	return listed.Protocols, nil
}

func (c gatewayCatalog) flows(r *http.Request, id string) ([]plugin.FlowDefinition, bool, error) {
	if definitions, ok, err := c.local.flows(r, id); ok || err != nil {
		return definitions, ok, err
	}

	// Only an id the gateway lists is asked for, so what a caller typed is
	// never placed in a request path.
	listed, err := c.protocols(r)
	if err != nil {
		return nil, false, err
	}
	known := false
	for _, protocol := range listed {
		if protocol.ID == id {
			known = true
			break
		}
	}
	if !known {
		return nil, false, nil
	}

	var answer struct {
		Flows []plugin.FlowDefinition `json:"flows"`
	}
	status, err := c.get(r, &answer, "api", "protocols", id, "flows")
	if err != nil {
		return nil, false, err
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("the flows of protocol %q are not available: the gateway answered %d", id, status)
	}
	return answer.Flows, true, nil
}

// get requests one catalog path from the gateway for the client that sent r,
// and decodes a 200 response into into. The service that answers counts
// requests per client, so the request names the client of r.
func (c gatewayCatalog) get(r *http.Request, into interface{}, elements ...string) (int, error) {
	request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, c.gateway.JoinPath(elements...).String(), nil)
	if err != nil {
		return 0, fmt.Errorf("the protocol catalog is not available: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	clientaddr.Forward(request, r)

	response, err := c.client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("the protocol catalog is not available: the gateway did not answer")
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxCatalogBytes)).Decode(into); err != nil {
		return 0, fmt.Errorf("the protocol catalog is not available: the gateway's answer is not the catalog: %w", err)
	}
	return response.StatusCode, nil
}

// parseGatewayURL reads the gateway's base URL from configuration.
func parseGatewayURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("%q is not an http or https URL", raw)
	}
	return parsed, nil
}
