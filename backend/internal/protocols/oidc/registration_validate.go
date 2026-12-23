package oidc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// registrationRequest is the subset of OIDC Dynamic Client Registration metadata
// this OP understands. decodeRegistrationRequest reads these members and
// ignores every other (OIDC Dynamic Client Registration 1.0 Section 3.2 /
// RFC 7591 Section 2).
type registrationRequest struct {
	ClientID                    string       `json:"client_id"`
	ClientSecret                string       `json:"client_secret"`
	RedirectURIs                []string     `json:"redirect_uris"`
	ResponseTypes               []string     `json:"response_types"`
	GrantTypes                  []string     `json:"grant_types"`
	ApplicationType             string       `json:"application_type"`
	Contacts                    []string     `json:"contacts"`
	ClientName                  string       `json:"client_name"`
	LogoURI                     string       `json:"logo_uri"`
	ClientURI                   string       `json:"client_uri"`
	PolicyURI                   string       `json:"policy_uri"`
	TosURI                      string       `json:"tos_uri"`
	JwksURI                     string       `json:"jwks_uri"`
	Jwks                        *crypto.JWKS `json:"jwks"`
	SubjectType                 string       `json:"subject_type"`
	SectorIdentifierURI         string       `json:"sector_identifier_uri"`
	IDTokenSignedResponseAlg    string       `json:"id_token_signed_response_alg"`
	UserinfoSignedResponseAlg   string       `json:"userinfo_signed_response_alg"`
	RequestObjectSigningAlg     string       `json:"request_object_signing_alg"`
	TokenEndpointAuthMethod     string       `json:"token_endpoint_auth_method"`
	TokenEndpointAuthSigningAlg string       `json:"token_endpoint_auth_signing_alg"`
	DefaultMaxAge               *int64       `json:"default_max_age"`
	RequireAuthTime             *bool        `json:"require_auth_time"`
	InitiateLoginURI            string       `json:"initiate_login_uri"`
	Scope                       string       `json:"scope"`
}

type registrationValidationError struct {
	Code        string
	Description string
}

func (e *registrationValidationError) Error() string {
	return e.Description
}

func invalidRedirectURI(desc string) error {
	return &registrationValidationError{Code: "invalid_redirect_uri", Description: desc}
}

func invalidClientMetadata(desc string) error {
	return &registrationValidationError{Code: "invalid_client_metadata", Description: desc}
}

func validateRegistrationRequest(req *registrationRequest) error {
	if req == nil {
		return invalidClientMetadata("registration request is required")
	}
	if len(req.RedirectURIs) == 0 {
		return invalidRedirectURI("redirect_uris is required (OpenID Connect Dynamic Client Registration 1.0 Section 2)")
	}

	applicationType := strings.TrimSpace(req.ApplicationType)
	if applicationType == "" {
		applicationType = "web"
	}
	if applicationType != "web" && applicationType != "native" {
		return invalidClientMetadata("application_type must be web or native")
	}
	req.ApplicationType = applicationType

	responseTypes, grantTypes, err := normalizeResponseAndGrantTypes(req.ResponseTypes, req.GrantTypes)
	if err != nil {
		return err
	}
	req.ResponseTypes = responseTypes
	req.GrantTypes = grantTypes

	usesImplicit := containsValue(grantTypes, "implicit")
	for _, raw := range req.RedirectURIs {
		if err := validateRedirectURI(raw, applicationType, usesImplicit); err != nil {
			return err
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}
	switch authMethod {
	case "client_secret_basic", "client_secret_post", "private_key_jwt", "none":
	default:
		return invalidClientMetadata("unsupported token_endpoint_auth_method")
	}
	req.TokenEndpointAuthMethod = authMethod

	if req.Jwks != nil && strings.TrimSpace(req.JwksURI) != "" {
		return invalidClientMetadata("jwks and jwks_uri must not be used together (OIDC Dynamic Client Registration 1.0 Section 2)")
	}
	if strings.TrimSpace(req.JwksURI) != "" {
		if err := validateHTTPSURL(req.JwksURI, "jwks_uri"); err != nil {
			return err
		}
	}
	if req.Jwks != nil {
		if err := validatePublicJWKS(req.Jwks); err != nil {
			return err
		}
	}
	if authMethod == "private_key_jwt" && req.Jwks == nil && strings.TrimSpace(req.JwksURI) == "" {
		return invalidClientMetadata("private_key_jwt requires jwks or jwks_uri")
	}

	if strings.TrimSpace(req.SubjectType) != "" && req.SubjectType != "public" && req.SubjectType != "pairwise" {
		return invalidClientMetadata("subject_type must be public or pairwise")
	}
	if req.SubjectType == "" {
		req.SubjectType = "public"
	}
	if req.SubjectType == "pairwise" {
		if err := validatePairwiseSectorRequest(req); err != nil {
			return err
		}
	} else if strings.TrimSpace(req.SectorIdentifierURI) != "" {
		return invalidClientMetadata("sector_identifier_uri is valid only for subject_type=pairwise")
	}

	idTokenAlg := strings.TrimSpace(req.IDTokenSignedResponseAlg)
	if idTokenAlg == "" {
		idTokenAlg = "RS256"
	}
	if idTokenAlg != "RS256" {
		return invalidClientMetadata("id_token_signed_response_alg must be RS256")
	}
	req.IDTokenSignedResponseAlg = idTokenAlg

	if alg := strings.TrimSpace(req.UserinfoSignedResponseAlg); alg != "" && alg != "RS256" {
		return invalidClientMetadata("userinfo_signed_response_alg must be RS256 when requested")
	}
	if alg := strings.TrimSpace(req.RequestObjectSigningAlg); alg != "" && !containsValue(requestObjectSigningAlgs, alg) {
		return invalidClientMetadata("request_object_signing_alg must be RS256 or none when requested")
	}
	if alg := strings.TrimSpace(req.TokenEndpointAuthSigningAlg); alg != "" {
		switch alg {
		case "RS256", "ES256", "EdDSA":
		default:
			return invalidClientMetadata("unsupported token_endpoint_auth_signing_alg")
		}
	}

	for _, field := range []struct {
		name  string
		value string
	}{
		{"logo_uri", req.LogoURI},
		{"client_uri", req.ClientURI},
		{"policy_uri", req.PolicyURI},
		{"tos_uri", req.TosURI},
	} {
		if strings.TrimSpace(field.value) == "" {
			continue
		}
		if err := validateHTTPSURL(field.value, field.name); err != nil {
			return err
		}
	}

	if err := validateDisplayedURIHosts(req); err != nil {
		return err
	}

	if uri := strings.TrimSpace(req.InitiateLoginURI); uri != "" {
		if err := validateHTTPSURL(uri, "initiate_login_uri"); err != nil {
			return err
		}
	}

	if req.DefaultMaxAge != nil && *req.DefaultMaxAge < 0 {
		return invalidClientMetadata("default_max_age must be non-negative")
	}

	return nil
}

// validateRegistrationUpdateRequest applies RFC 7592 Section 2.2 checks that
// only apply to an authenticated replacement of an existing registration.
func validateRegistrationUpdateRequest(body []byte, req *registrationRequest, client *models.Client) error {
	if client == nil {
		return invalidClientMetadata("client registration is required")
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return invalidClientMetadata("client_id is required for a registration update")
	}
	if req.ClientID != client.ID {
		return invalidClientMetadata("client_id must match the client configuration endpoint")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return invalidClientMetadata("registration request must be a JSON object")
	}
	for _, name := range []string{
		"registration_access_token",
		"registration_client_uri",
		"client_secret_expires_at",
		"client_id_issued_at",
	} {
		if _, present := fields[name]; present {
			return invalidClientMetadata(name + " must not be included in a registration update")
		}
	}
	_, includesSecret := fields["client_secret"]
	if client.Secret != "" && !includesSecret {
		return invalidClientMetadata("client_secret is required for a confidential client registration update")
	}
	if includesSecret && !subtleConstantTimeEqual(client.Secret, req.ClientSecret) {
		return invalidClientMetadata("client_secret must match the currently issued client secret")
	}
	return nil
}

func normalizeResponseAndGrantTypes(responseTypes, grantTypes []string) ([]string, []string, error) {
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	normalizedRT := make([]string, 0, len(responseTypes))
	seenRT := map[string]bool{}
	for _, rt := range responseTypes {
		canonical, ok := canonicalizeResponseType(rt)
		if !ok {
			return nil, nil, invalidClientMetadata("unsupported response_type: " + rt)
		}
		if seenRT[canonical] {
			continue
		}
		seenRT[canonical] = true
		normalizedRT = append(normalizedRT, canonical)
	}

	if len(grantTypes) == 0 {
		grantTypes = defaultGrantTypesForResponseTypes(normalizedRT)
	}
	normalizedGT := make([]string, 0, len(grantTypes))
	seenGT := map[string]bool{}
	for _, gt := range grantTypes {
		gt = strings.TrimSpace(gt)
		switch gt {
		case "authorization_code", "implicit", "refresh_token":
		default:
			return nil, nil, invalidClientMetadata("unsupported grant_type: " + gt)
		}
		if seenGT[gt] {
			continue
		}
		seenGT[gt] = true
		normalizedGT = append(normalizedGT, gt)
	}

	required := defaultGrantTypesForResponseTypes(normalizedRT)
	for _, need := range required {
		if !seenGT[need] {
			return nil, nil, invalidClientMetadata(fmt.Sprintf("grant_types must include %s for the registered response_types", need))
		}
	}
	return normalizedRT, normalizedGT, nil
}

func defaultGrantTypesForResponseTypes(responseTypes []string) []string {
	needCode := false
	needImplicit := false
	for _, rt := range responseTypes {
		parts := strings.Fields(rt)
		for _, part := range parts {
			switch part {
			case "code":
				needCode = true
			case "token", "id_token":
				needImplicit = true
			}
		}
	}
	out := make([]string, 0, 2)
	if needCode {
		out = append(out, "authorization_code")
	}
	if needImplicit {
		out = append(out, "implicit")
	}
	if len(out) == 0 {
		out = []string{"authorization_code"}
	}
	return out
}

func canonicalizeResponseType(raw string) (string, bool) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 0 {
		return "", false
	}
	seen := map[string]bool{}
	for _, part := range parts {
		switch part {
		case "code", "token", "id_token":
		default:
			return "", false
		}
		seen[part] = true
	}
	canonicalOrder := []string{"code", "id_token", "token"}
	sorted := make([]string, 0, len(seen))
	for _, part := range canonicalOrder {
		if seen[part] {
			sorted = append(sorted, part)
		}
	}
	value := strings.Join(sorted, " ")
	switch value {
	case "code", "token", "id_token", "id_token token", "code id_token", "code token", "code id_token token":
		return value, true
	default:
		return "", false
	}
}

// validateRedirectURI holds a redirect_uri to OpenID Connect Dynamic Client
// Registration 1.0 Section 2, application_type: "Web Clients using the OAuth
// Implicit Grant Type MUST only register URLs using the https scheme as
// redirect_uris; they MUST NOT use localhost as the hostname. Native Clients
// MUST only register redirect_uris using custom URI schemes or loopback URLs
// using the http scheme; loopback URLs use localhost or the IP loopback
// literals 127.0.0.1 or [::1] as the hostname." And: "The Authorization
// Server MUST verify that all the registered redirect_uris conform to these
// constraints."
//
// The value is checked as the Client sent it, because that is the string an
// Authorization Request's redirect_uri is compared with.
func validateRedirectURI(raw, applicationType string, usesImplicit bool) error {
	if raw == "" {
		return invalidRedirectURI("redirect_uris entries must not be empty")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return invalidRedirectURI("redirect_uris must be valid absolute URIs: white space is not a URI character (RFC 3986 Section 2)")
	}
	if strings.Contains(raw, "#") {
		return invalidRedirectURI("redirect_uris must not include a fragment (RFC 6749 Section 3.1.2)")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return invalidRedirectURI("redirect_uris must be valid absolute URIs")
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	switch applicationType {
	case "web":
		if usesImplicit && scheme != "https" {
			return invalidRedirectURI("web clients using the implicit grant type must register https redirect_uris (OpenID Connect Dynamic Client Registration 1.0 Section 2)")
		}
		if scheme != "https" {
			// "Authorization Servers MAY reject Redirection URI values using
			// the http scheme, other than the loopback case for Native
			// Clients." A web client that does not use the implicit grant
			// type may register an http loopback URL; every other http URL
			// is refused.
			if scheme == "http" && isLoopbackLiteral(host) {
				return nil
			}
			return invalidRedirectURI("web clients must register https redirect_uris (except loopback http)")
		}
		if host == "localhost" {
			return invalidRedirectURI("web clients must not use localhost as the hostname")
		}
		if host == "" {
			return invalidRedirectURI("redirect_uris must include a host")
		}
	case "native":
		switch {
		case scheme == "http" && isLoopbackLiteral(host):
			return nil
		case scheme == "http" || scheme == "https":
			return invalidRedirectURI("native clients must register redirect_uris using custom URI schemes or loopback http URLs (OpenID Connect Dynamic Client Registration 1.0 Section 2)")
		case !isPrivateUseScheme(scheme):
			return invalidRedirectURI("a native client's custom URI scheme must be a reverse domain name, such as com.example.app; a scheme without a period is refused (RFC 8252 Section 8.4)")
		}
	}
	return nil
}

// isPrivateUseScheme reports whether scheme is a custom URI scheme a native
// app can claim as its own. RFC 8252 Section 7.1: "When choosing a URI scheme
// to associate with the app, apps MUST use a URI scheme based on a domain
// name under their control, expressed in reverse order, as recommended by
// Section 3.8 of [RFC7595] for private-use URI schemes." Section 8.4: "For
// private-use URI scheme-based redirects, authorization servers SHOULD
// enforce the requirement in Section 7.1 that clients use schemes that are
// reverse domain name based. At a minimum, any private-use URI scheme that
// doesn't contain a period character (".") SHOULD be rejected."
//
// A reverse domain name has at least two labels and no empty one. No scheme
// that a user agent executes or renders as a document (javascript, data,
// vbscript, blob, file, about) has a period, so none of them registers.
func isPrivateUseScheme(scheme string) bool {
	labels := strings.Split(scheme, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
	}
	return true
}

// privateUseSchemeHost is the domain name a private-use URI scheme is built
// from: com.example.app names app.example.com (RFC 8252 Section 7.1).
func privateUseSchemeHost(scheme string) string {
	labels := strings.Split(scheme, ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	return strings.Join(labels, ".")
}

// validateDisplayedURIHosts applies OpenID Connect Dynamic Client
// Registration 1.0 Section 9.1: "The Authorization Server SHOULD check to see
// if the logo_uri and policy_uri have the same host as the hosts defined in
// the array of redirect_uris." Both are shown to the End-User on the sign-in
// page, so a registration whose logo_uri or policy_uri is on a host none of
// its redirect_uris uses is refused. The host of a private-use URI scheme
// redirect_uri is the domain name the scheme is built from.
func validateDisplayedURIHosts(req *registrationRequest) error {
	hosts := make(map[string]struct{}, len(req.RedirectURIs))
	for _, raw := range req.RedirectURIs {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if isPrivateUseScheme(scheme) {
			hosts[privateUseSchemeHost(scheme)] = struct{}{}
			continue
		}
		if host := strings.ToLower(parsed.Hostname()); host != "" {
			hosts[host] = struct{}{}
		}
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"logo_uri", req.LogoURI},
		{"policy_uri", req.PolicyURI},
	} {
		if strings.TrimSpace(field.value) == "" {
			continue
		}
		parsed, err := url.Parse(strings.TrimSpace(field.value))
		if err != nil {
			return invalidClientMetadata(field.name + " must be a valid absolute URI")
		}
		if _, same := hosts[strings.ToLower(parsed.Hostname())]; !same {
			return invalidClientMetadata(field.name + " must have the same host as one of the redirect_uris (OpenID Connect Dynamic Client Registration 1.0 Section 9.1)")
		}
	}
	return nil
}

// isLoopbackLiteral reports whether host is one of the three loopback
// hostnames the registration rules name: localhost, 127.0.0.1 or [::1].
func isLoopbackLiteral(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func validateHTTPSURL(raw, field string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return invalidClientMetadata(field + " must be a valid absolute URI")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return invalidClientMetadata(field + " must use the https scheme")
	}
	if parsed.Fragment != "" {
		return invalidClientMetadata(field + " must not include a fragment")
	}
	return nil
}

func validatePublicJWKS(jwks *crypto.JWKS) error {
	if jwks == nil || len(jwks.Keys) == 0 {
		return invalidClientMetadata("jwks must contain at least one key")
	}
	for _, key := range jwks.Keys {
		if crypto.JWKContainsPrivateMaterial(key) {
			return invalidClientMetadata("jwks must not contain private or symmetric key values")
		}
		if key.Kty == "" {
			return invalidClientMetadata("jwks keys must include kty")
		}
	}
	return nil
}

// registrationMemberNames are the member names of registrationRequest, as
// they are written in a registration request.
var registrationMemberNames = func() map[string]bool {
	names := map[string]bool{}
	fields := reflect.TypeOf(registrationRequest{})
	for i := 0; i < fields.NumField(); i++ {
		name, _, _ := strings.Cut(fields.Field(i).Tag.Get("json"), ",")
		names[name] = true
	}
	return names
}()

// decodeRegistrationRequest reads the Client Metadata this OpenID Provider
// understands from the body of a registration request. OpenID Connect Dynamic
// Client Registration 1.0 Section 3.2: "An Authorization Server MAY ignore
// values provided by the client and MUST ignore any fields sent by the Client
// that it does not understand."
//
// A member is understood when its name is a Client Metadata name code point
// for code point (Section 6). encoding/json also matches a struct field to a
// name that differs from it in letter case, which would let Redirect_Uris
// stand for redirect_uris, so every other member is dropped before the
// object is decoded.
func decodeRegistrationRequest(body []byte) (*registrationRequest, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil || members == nil {
		return nil, invalidClientMetadata("registration request must be a JSON object")
	}
	for name := range members {
		if !registrationMemberNames[name] {
			delete(members, name)
		}
	}
	understood, err := json.Marshal(members)
	if err != nil {
		return nil, invalidClientMetadata("registration request must be a JSON object")
	}
	var req registrationRequest
	if err := json.Unmarshal(understood, &req); err != nil {
		return nil, invalidClientMetadata("registration request must be a JSON object")
	}
	return &req, nil
}

// validatePairwiseSectorRequest applies OIDC Core Section 8.1 before the
// registration endpoint fetches a provided sector identifier document.
func validatePairwiseSectorRequest(req *registrationRequest) error {
	hosts := make(map[string]struct{})
	for _, raw := range req.RedirectURIs {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Hostname() == "" {
			return invalidRedirectURI("redirect_uris must contain valid hosts for pairwise subjects")
		}
		hosts[strings.ToLower(parsed.Hostname())] = struct{}{}
	}
	if strings.TrimSpace(req.SectorIdentifierURI) == "" {
		if len(hosts) > 1 {
			return invalidClientMetadata("pairwise clients with multiple redirect URI hosts require sector_identifier_uri")
		}
		return nil
	}
	return validateHTTPSURL(req.SectorIdentifierURI, "sector_identifier_uri")
}

// validateSectorIdentifierDocument fetches the sector_identifier_uri document
// and holds it to OpenID Connect Dynamic Client Registration 1.0 Section 5,
// which says of the check: "This MUST be validated at registration time".
func (p *Plugin) validateSectorIdentifierDocument(req *registrationRequest) error {
	if req.SubjectType != "pairwise" || strings.TrimSpace(req.SectorIdentifierURI) == "" {
		return nil
	}
	document, err := fetchSectorIdentifierDocument(req.SectorIdentifierURI)
	if err != nil {
		return invalidClientMetadata("sector_identifier_uri validation failed: " + err.Error())
	}
	return sectorDocumentListsRedirectURIs(document, req.RedirectURIs)
}

// sectorDocumentListsRedirectURIs applies Section 5 to a fetched document:
// "The value of the sector_identifier_uri MUST be a URL using the https
// scheme that references a JSON file containing an array of redirect_uri
// values. The values registered in redirect_uris MUST be included in the
// elements of the array, or registration MUST fail."
func sectorDocumentListsRedirectURIs(document []byte, registered []string) error {
	var listed []string
	if err := json.Unmarshal(document, &listed); err != nil {
		return invalidClientMetadata("sector_identifier_uri validation failed: sector_identifier_uri must contain a JSON array of redirect_uri values")
	}
	allowed := make(map[string]struct{}, len(listed))
	for _, redirectURI := range listed {
		allowed[redirectURI] = struct{}{}
	}
	for _, redirectURI := range registered {
		if _, found := allowed[redirectURI]; !found {
			return invalidClientMetadata("sector_identifier_uri does not list every registered redirect_uri")
		}
	}
	return nil
}

const maxSectorIdentifierDocumentBytes = 64 * 1024

// fetchSectorIdentifierDocument reads the document through the guarded
// outbound client, which refuses non-public destinations.
func fetchSectorIdentifierDocument(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("sector_identifier_uri must be an HTTPS URL without userinfo or fragment")
	}
	return guardedHTTPSGet("sector_identifier_uri", parsed, "application/json", maxSectorIdentifierDocumentBytes, 0)
}
