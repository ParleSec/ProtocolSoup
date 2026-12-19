package oid4vp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ClientIDPrefix is a Client Identifier Prefix (OpenID4VP 1.0 Section 5.9), or
// pre-registered for a Client Identifier that carries none.
type ClientIDPrefix string

const (
	ClientIDPrefixPreRegistered           ClientIDPrefix = "pre-registered"
	ClientIDPrefixRedirectURI             ClientIDPrefix = "redirect_uri"
	ClientIDPrefixDecentralizedIdentifier ClientIDPrefix = "decentralized_identifier"
	ClientIDPrefixOpenIDFederation        ClientIDPrefix = "openid_federation"
	ClientIDPrefixX509SANDNS              ClientIDPrefix = "x509_san_dns"
	ClientIDPrefixX509Hash                ClientIDPrefix = "x509_hash"
	ClientIDPrefixVerifierAttestation     ClientIDPrefix = "verifier_attestation"
	ClientIDPrefixUnknown                 ClientIDPrefix = "unknown"
)

var definedClientIDPrefixes = map[string]ClientIDPrefix{
	"redirect_uri":             ClientIDPrefixRedirectURI,
	"decentralized_identifier": ClientIDPrefixDecentralizedIdentifier,
	"openid_federation":        ClientIDPrefixOpenIDFederation,
	"x509_san_dns":             ClientIDPrefixX509SANDNS,
	"x509_hash":                ClientIDPrefixX509Hash,
	"verifier_attestation":     ClientIDPrefixVerifierAttestation,
}

// ParseClientIDPrefixName resolves the client_id_prefix value of a
// request-creation request to a Client Identifier Prefix this verifier knows.
func ParseClientIDPrefixName(raw string) (ClientIDPrefix, error) {
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		return ClientIDPrefixUnknown, fmt.Errorf("client_id_prefix is required")
	}
	if normalized == string(ClientIDPrefixPreRegistered) {
		return ClientIDPrefixPreRegistered, nil
	}
	prefix, ok := definedClientIDPrefixes[normalized]
	if !ok {
		return ClientIDPrefixUnknown, fmt.Errorf("client_id_prefix %q is not supported", normalized)
	}
	return prefix, nil
}

// DefaultClientIDPrefixSet returns the Client Identifier Prefixes the verifier
// supports with no signing material provisioned.
func DefaultClientIDPrefixSet() map[ClientIDPrefix]struct{} {
	return map[ClientIDPrefix]struct{}{
		ClientIDPrefixRedirectURI: {},
	}
}

// ParseClientIDPrefix resolves the Client Identifier Prefix of a client_id value.
func ParseClientIDPrefix(clientID string) (ClientIDPrefix, error) {
	trimmed := strings.TrimSpace(clientID)
	if trimmed == "" {
		return ClientIDPrefixUnknown, fmt.Errorf("client_id is required")
	}

	idx := strings.Index(trimmed, ":")
	if idx == -1 {
		return ClientIDPrefixPreRegistered, nil
	}

	prefix, ok := definedClientIDPrefixes[trimmed[:idx]]
	if !ok {
		// OID4VP 1.0 Final §5.9.2 permits an unrecognized or unsupported
		// Client Identifier Prefix to fall back to a pre-registered client.
		// Classification as pre-registered keeps support policy explicit in
		// ValidateSupportedClientIDPrefix instead of returning Unknown+nil.
		return ClientIDPrefixPreRegistered, nil
	}
	return prefix, nil
}

// ValidateSupportedClientIDPrefix refuses a client_id whose Client Identifier
// Prefix is not in the supported set.
func ValidateSupportedClientIDPrefix(clientID string, supported map[ClientIDPrefix]struct{}) error {
	prefix, err := ParseClientIDPrefix(clientID)
	if err != nil {
		return err
	}

	if _, ok := supported[prefix]; !ok {
		return fmt.Errorf("this profile does not support Client Identifier Prefix %q", prefix)
	}
	return nil
}

// credentialQueryIDPattern is the id of a Credential Query (OID4VP 1.0 Section
// 6.1): "a non-empty string consisting of alphanumeric, underscore (_), or
// hyphen (-) characters".
var credentialQueryIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// compactJWSPattern is the JWS Compact Serialization (RFC 7515 Section 7.1):
// three base64url parts separated by periods.
var compactJWSPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ValidateDCQLQueryContract enforces OpenID4VP's dcql_query vs scope alias XOR rule.
func ValidateDCQLQueryContract(dcqlQuery string, scopeAlias string) error {
	hasDCQL := strings.TrimSpace(dcqlQuery) != ""
	hasScopeAlias := strings.TrimSpace(scopeAlias) != ""

	switch {
	case hasDCQL && hasScopeAlias:
		return fmt.Errorf("dcql_query and scope alias are mutually exclusive")
	case !hasDCQL && !hasScopeAlias:
		return fmt.Errorf("either dcql_query or scope alias is required")
	default:
		return nil
	}
}

// ValidateResponseMode enforces the response modes implemented by this verifier.
func ValidateResponseMode(responseMode string) error {
	switch strings.TrimSpace(responseMode) {
	case responseModeDirectPost, responseModeDirectPostJWT, responseModeDCAPI, responseModeDCAPIJWT:
		return nil
	default:
		return fmt.Errorf("response_mode %q is not supported", strings.TrimSpace(responseMode))
	}
}

// ValidateDirectPostContract enforces response_uri and redirect_uri constraints for direct_post modes.
func ValidateDirectPostContract(responseMode string, responseURI string, redirectURI string) error {
	mode := strings.TrimSpace(responseMode)
	if mode != "direct_post" && mode != "direct_post.jwt" {
		return nil
	}

	if strings.TrimSpace(responseURI) == "" {
		return fmt.Errorf("response_uri is required for response_mode %q", mode)
	}
	if strings.TrimSpace(redirectURI) != "" {
		return fmt.Errorf("redirect_uri must not be present for response_mode %q", mode)
	}
	return nil
}

// ValidateRequestObjectType enforces the request object typ header value.
func ValidateRequestObjectType(typ string) error {
	if strings.TrimSpace(typ) != "oauth-authz-req+jwt" {
		return fmt.Errorf("request object typ must be oauth-authz-req+jwt")
	}
	return nil
}

// ValidateCredentialQueries enforces OID4VP 1.0 Section 6 and 6.1 on a
// dcql_query, and Appendix B.1 on its W3C Verifiable Credential queries.
// Section 6 makes credentials "REQUIRED. A non-empty array of Credential
// Queries". Section 6.1: "Each entry in credentials MUST be an object with the
// following properties": id, "REQUIRED. [...] The value MUST be a non-empty
// string consisting of alphanumeric, underscore (_), or hyphen (-) characters.
// Within the Authorization Request, the same id MUST NOT be present more than
// once."; format, "REQUIRED. A string that specifies the format of the
// requested Credential. Valid Credential Format Identifier values are defined
// in Appendix B."; and meta, "REQUIRED. An object". Appendix B defines
// jwt_vc_json and ldp_vc for W3C credentials and no jwt_vc_json-ld, and B.1.1
// makes the meta parameter type_values "REQUIRED. A non-empty array of string
// arrays."
func ValidateCredentialQueries(dcqlQuery string) error {
	if strings.TrimSpace(dcqlQuery) == "" {
		return nil
	}
	var query struct {
		Credentials []json.RawMessage `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(dcqlQuery), &query); err != nil {
		return fmt.Errorf("dcql_query must be a JSON object whose credentials is an array (OpenID4VP 1.0 Section 6)")
	}
	if len(query.Credentials) == 0 {
		return fmt.Errorf("dcql_query credentials is REQUIRED, a non-empty array of Credential Queries (OpenID4VP 1.0 Section 6)")
	}
	seenIDs := make(map[string]struct{}, len(query.Credentials))
	for index, rawCredential := range query.Credentials {
		var credential map[string]interface{}
		if err := json.Unmarshal(rawCredential, &credential); err != nil || credential == nil {
			return fmt.Errorf("dcql_query credentials[%d] must be an object (OpenID4VP 1.0 Section 6.1)", index)
		}
		id, _ := credential["id"].(string)
		if !credentialQueryIDPattern.MatchString(id) {
			return fmt.Errorf("dcql_query credentials[%d]: id is REQUIRED, a non-empty string of alphanumeric, underscore or hyphen characters (OpenID4VP 1.0 Section 6.1)", index)
		}
		if _, duplicate := seenIDs[id]; duplicate {
			return fmt.Errorf("dcql_query credential %q: the same id must not be present more than once (OpenID4VP 1.0 Section 6.1)", id)
		}
		seenIDs[id] = struct{}{}
		format, _ := credential["format"].(string)
		switch format {
		case credentialFormatDCSdJWT, credentialFormatMsoMdoc, credentialFormatJWTVCJSON, credentialFormatLDPVC:
		case "":
			return fmt.Errorf("dcql_query credential %q: format is REQUIRED (OpenID4VP 1.0 Section 6.1)", id)
		case "jwt_vc_json-ld":
			return fmt.Errorf("dcql_query credential %q: jwt_vc_json-ld is not a Credential Format Identifier OpenID4VP 1.0 Appendix B defines", id)
		default:
			return fmt.Errorf("dcql_query credential %q: this Verifier verifies dc+sd-jwt, mso_mdoc, jwt_vc_json and ldp_vc presentations, not format %q", id, format)
		}
		if _, isObject := credential["meta"].(map[string]interface{}); !isObject {
			return fmt.Errorf("dcql_query credential %q: meta is REQUIRED, an object (OpenID4VP 1.0 Section 6.1)", id)
		}
		if format != credentialFormatJWTVCJSON && format != credentialFormatLDPVC {
			continue
		}
		if binding, present := credential["require_cryptographic_holder_binding"].(bool); present && !binding {
			return fmt.Errorf("dcql_query credential %q: this Verifier verifies Verifiable Presentations, so require_cryptographic_holder_binding must not be false for %s", id, format)
		}
		meta, _ := credential["meta"].(map[string]interface{})
		alternatives, _ := meta["type_values"].([]interface{})
		if len(alternatives) == 0 {
			return fmt.Errorf("dcql_query credential %q: meta.type_values is REQUIRED for %s, a non-empty array of string arrays (OpenID4VP 1.0 Appendix B.1.1)", id, format)
		}
		for _, alternative := range alternatives {
			types, isArray := alternative.([]interface{})
			if !isArray || len(types) == 0 {
				return fmt.Errorf("dcql_query credential %q: each meta.type_values element is a non-empty array of fully expanded types (OpenID4VP 1.0 Appendix B.1.1)", id)
			}
			for _, expandedType := range types {
				if value, isString := expandedType.(string); !isString || strings.TrimSpace(value) == "" {
					return fmt.Errorf("dcql_query credential %q: each meta.type_values type is a non-empty string (OpenID4VP 1.0 Appendix B.1.1)", id)
				}
			}
		}
	}
	return nil
}

// ValidateNoncePresence enforces non-empty nonce value for OpenID4VP requests.
func ValidateNoncePresence(nonce string) error {
	if strings.TrimSpace(nonce) == "" {
		return fmt.Errorf("nonce is required")
	}
	return nil
}
