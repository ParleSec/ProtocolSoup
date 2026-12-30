package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

//go:embed agent-skills/use-wallet-harness.md
var walletSkillMarkdown string

const (
	walletDocsURL           = "https://docs.protocolsoup.com/deploy/services/wallet/"
	walletOID4VCIDocsURL    = "https://docs.protocolsoup.com/protocols/oid4vci/"
	walletOID4VPDocsURL     = "https://docs.protocolsoup.com/protocols/oid4vp/"
	walletAgentSkillName    = "use-wallet-harness"
	walletAgentSkillsSchema = "https://schemas.agentskills.io/discovery/0.2.0/schema.json"
	walletContentSignal     = "search=yes, ai-input=yes, ai-train=yes"
)

type walletAgentSkill struct {
	name        string
	description string
	body        string
}

func (s *walletHarnessServer) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/health", s.handleHealth)
	// The routes on which the wallet acts for a client: each can have it send
	// an issuer or a verifier requests of its own, so each client network is
	// allowed a number of them a minute.
	mux.Handle("/authorize", s.perClient(s.handleAuthorize))
	mux.Handle("/submit", s.perClient(s.handleSubmit))
	mux.Handle("/api/resolve", s.perClient(s.handleAPIResolve))
	mux.Handle("/api/session", s.perClient(s.handleAPISession))
	mux.Handle("/api/issue", s.perClient(s.handleAPIIssue))
	mux.Handle("/api/import", s.perClient(s.handleAPIImport))
	mux.Handle("/api/refresh", s.perClient(s.handleAPIRefresh))
	mux.Handle("/api/oid4vci/callback", s.perClient(s.handleAPIOID4VCICallback))
	mux.Handle("/api/preview", s.perClient(s.handleAPIPreview))
	mux.Handle("/api/present", s.perClient(s.handleAPIPresent))
	mux.Handle("/api/decline", s.perClient(s.handleAPIDecline))
	mux.Handle(verifierRedirectPath+"{handle}", s.perClient(s.handleVerifierRedirect))
	mux.HandleFunc("/.well-known/did.json", s.handleWalletDIDDocument)
	mux.HandleFunc("/wallet/", s.handleWalletDIDDocument)
	mux.HandleFunc("/llms.txt", s.handleLLMsTxt)
	mux.HandleFunc("/llms-full.txt", s.handleLLMsFullTxt)
	mux.HandleFunc("/robots.txt", s.handleRobotsTxt)
	mux.HandleFunc("/.well-known/api-catalog", s.handleAPICatalog)
	mux.HandleFunc("/.well-known/agent-skills/index.json", s.handleAgentSkillsIndex)
	mux.HandleFunc("/.well-known/agent-skills/{name}/SKILL.md", s.handleAgentSkill)
	mux.HandleFunc("/", s.handleWalletApp)
}

// perClient counts requests to handler per client network. A server that was
// given no limiter, as in a test of one handler, counts nothing.
func (s *walletHarnessServer) perClient(handler http.HandlerFunc) http.Handler {
	if s.requests == nil {
		return handler
	}
	return s.requests.Limit(handler)
}

func (s *walletHarnessServer) handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	origin := requestBaseURL(r)
	writePlain(w, http.StatusOK, "text/plain; charset=utf-8", walletLLMsTxt(origin, s.siteOrigin()))
}

func (s *walletHarnessServer) handleLLMsFullTxt(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	writePlain(w, http.StatusOK, "text/plain; charset=utf-8", s.walletSkill(requestBaseURL(r)).body)
}

func (s *walletHarnessServer) handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	origin := requestBaseURL(r)
	host := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	body := strings.Join([]string{
		"# Content Signals — https://contentsignals.org/",
		"#",
		"# search=yes, ai-input=yes, ai-train=yes",
		"# Indexing, inference-time grounding and training are all permitted.",
		"",
		"User-agent: *",
		"Content-Signal: " + walletContentSignal,
		"Allow: /",
		"Disallow: /api/",
		"Disallow: /submit",
		"Disallow: /health",
		"Disallow: /authorize",
		"",
		"Host: " + host,
		"Sitemap: " + origin + "/sitemap.xml",
		"",
	}, "\n")
	writePlain(w, http.StatusOK, "text/plain; charset=utf-8", body)
}

func (s *walletHarnessServer) handleAPICatalog(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	origin := requestBaseURL(r)
	site := s.siteOrigin()
	payload := map[string]interface{}{
		"linkset": []map[string]interface{}{
			{
				"anchor": origin + "/",
				"service-doc": []map[string]string{
					{"href": walletDocsURL, "type": "text/html", "title": "Wallet harness runtime contract"},
					{"href": walletOID4VCIDocsURL, "type": "text/html", "title": "OID4VCI protocol guide"},
					{"href": walletOID4VPDocsURL, "type": "text/html", "title": "OID4VP protocol guide"},
				},
				"describedby": []map[string]string{
					{"href": origin + "/llms.txt", "type": "text/plain", "title": "Wallet profile for agents"},
					{"href": origin + "/llms-full.txt", "type": "text/plain", "title": "Wallet API recipes for agents"},
					{"href": origin + "/.well-known/agent-skills/index.json", "type": "application/json", "title": "Agent skills index"},
					{"href": origin + "/.well-known/agent-skills/" + walletAgentSkillName + "/SKILL.md", "type": "text/markdown", "title": "Wallet agent skill"},
					{"href": site + "/", "type": "text/html", "title": "ProtocolSoup Looking Glass"},
				},
				"status": []map[string]string{
					{"href": origin + "/health", "type": "application/json", "title": "Runtime health"},
				},
			},
		},
	}
	body, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	w.Header().Set("Content-Type", "application/linkset+json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Link", `<`+origin+`/.well-known/api-catalog>; rel="self"; type="application/linkset+json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(body, '\n'))
}

func (s *walletHarnessServer) handleAgentSkillsIndex(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	origin := requestBaseURL(r)
	skill := s.walletSkill(origin)
	payload := map[string]interface{}{
		"$schema": walletAgentSkillsSchema,
		"skills": []map[string]string{
			{
				"name":        skill.name,
				"type":        "skill-md",
				"description": skill.description,
				"url":         origin + "/.well-known/agent-skills/" + skill.name + "/SKILL.md",
				"digest":      "sha256:" + sha256Hex(skill.body),
			},
		},
	}
	body, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writePlain(w, http.StatusOK, "application/json; charset=utf-8", string(body)+"\n")
}

func (s *walletHarnessServer) handleAgentSkill(w http.ResponseWriter, r *http.Request) {
	if !allowAgentGET(w, r) {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	skill := s.walletSkill(requestBaseURL(r))
	if name != skill.name {
		http.NotFound(w, r)
		return
	}
	writePlain(w, http.StatusOK, "text/markdown; charset=utf-8", skill.body)
}

func (s *walletHarnessServer) setAgentHeaders(w http.ResponseWriter, r *http.Request) {
	origin := requestBaseURL(r)
	w.Header().Set("Link", strings.Join([]string{
		`<` + origin + `/.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"`,
		`<` + walletDocsURL + `>; rel="service-doc"; type="text/html"`,
		`<` + origin + `/.well-known/agent-skills/index.json>; rel="describedby"; type="application/json"`,
		`<` + origin + `/llms.txt>; rel="alternate describedby"; type="text/plain"; title="llms.txt"`,
		`<` + origin + `/.well-known/agent-skills/` + walletAgentSkillName + `/SKILL.md>; rel="alternate"; type="text/markdown"; title="agent skill"`,
		`<` + origin + `/health>; rel="status"; type="application/json"`,
	}, ", "))
}

func (s *walletHarnessServer) siteOrigin() string {
	base := strings.TrimRight(strings.TrimSpace(s.targetBaseURL), "/")
	if base != "" {
		return base
	}
	return "https://protocolsoup.com"
}

func (s *walletHarnessServer) walletSkill(origin string) walletAgentSkill {
	site := s.siteOrigin()
	body := strings.ReplaceAll(walletSkillMarkdown, "{{ORIGIN}}", origin)
	body = strings.ReplaceAll(body, "{{SITE}}", site)
	body = strings.ReplaceAll(body, "{{DOCS}}", walletDocsURL)
	return walletAgentSkill{
		name:        walletAgentSkillName,
		description: "Issue and present verifiable credentials through the ProtocolSoup OID4VCI/OID4VP wallet harness.",
		body:        body,
	}
}

func allowAgentGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	return false
}

func writePlain(w http.ResponseWriter, status int, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func prefersMarkdown(acceptHeader string) bool {
	if strings.TrimSpace(acceptHeader) == "" {
		return false
	}
	type acceptEntry struct {
		typ string
		q   float64
	}
	var entries []acceptEntry
	for _, part := range strings.Split(acceptHeader, ",") {
		rawType, params, _ := strings.Cut(part, ";")
		typ := strings.ToLower(strings.TrimSpace(rawType))
		if typ == "" {
			continue
		}
		quality := 1.0
		for _, parameter := range strings.Split(params, ";") {
			name, value, ok := strings.Cut(parameter, "=")
			if !ok || strings.ToLower(strings.TrimSpace(name)) != "q" {
				continue
			}
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err == nil && parsed >= 0 && parsed <= 1 {
				quality = parsed
			}
		}
		entries = append(entries, acceptEntry{typ: typ, q: quality})
	}
	qualityOf := func(candidates ...string) float64 {
		best := 0.0
		for _, entry := range entries {
			for _, candidate := range candidates {
				if entry.typ == candidate && entry.q > best {
					best = entry.q
				}
			}
		}
		return best
	}
	markdown := qualityOf("text/markdown", "text/x-markdown")
	if markdown <= 0 {
		return false
	}
	html := qualityOf("text/html", "application/xhtml+xml", "text/*", "*/*")
	return markdown >= html
}

func walletLLMsTxt(origin, site string) string {
	return strings.Join([]string{
		"# ProtocolSoup Wallet Harness",
		"",
		"> Real OID4VCI issuance and OID4VP presentation wallet. This host is the holder, not Looking Glass and not an MCP server.",
		"",
		"## What this origin is",
		"",
		"- Issue mdoc (`mso_mdoc`) and SD-JWT VC credentials from a live issuer.",
		"- Present those credentials to a live verifier (`direct_post` / `direct_post.jwt`, including HAIP).",
		"- Looking Glass on " + site + " creates issuer/verifier traffic; this wallet performs the holder-side hops.",
		"- Headless interface: HTTP JSON (`/api/issue`, `/api/import`, `/api/refresh`, `/api/resolve`, `/api/present`, `/api/decline`, `/api/session`, `/submit`). QR and deeplinks are human handoffs.",
		"",
		"## Start here",
		"",
		"- [API recipes](" + origin + "/llms-full.txt)",
		"- [Agent skill](" + origin + "/.well-known/agent-skills/" + walletAgentSkillName + "/SKILL.md)",
		"- [API catalog](" + origin + "/.well-known/api-catalog)",
		"- [Health](" + origin + "/health)",
		"- [Runtime docs](" + walletDocsURL + ")",
		"- [Docs llms.txt](https://docs.protocolsoup.com/llms.txt)",
		"- [Looking Glass](" + site + "/looking-glass)",
		"- [ProtocolSoup MCP](" + site + "/mcp) — read-only catalog/decode on the apex host; not served here",
		"",
		"`Accept: text/markdown` on `" + origin + "/` returns the same recipes without executing JavaScript.",
		"",
	}, "\n")
}
