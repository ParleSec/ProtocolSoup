package main

import "testing"

// The gateway routes to each service its deployment docs name a variable for
// (deploy/environment-variables.mdx, Gateway), and reads the URL from that
// variable. A service whose variable is unset has no URL, and the gateway
// leaves it out.
func TestGatewayReadsEachDocumentedUpstreamVariable(t *testing.T) {
	documented := map[string]string{
		"FEDERATION_SERVICE_URL": "http://federation-service:8080",
		"VC_SERVICE_URL":         "http://vc-service:8080",
		"SCIM_SERVICE_URL":       "http://scim-service:8080",
		"SPIFFE_SERVICE_URL":     "http://spiffe-service:8080",
		"SSF_SERVICE_URL":        "http://ssf-service:8080",
	}
	for variable := range documented {
		t.Setenv(variable, "")
	}
	for _, upstream := range upstreamsFromEnv() {
		if upstream.BaseURL != "" {
			t.Errorf("upstream %s has URL %q with no variable set", upstream.Name, upstream.BaseURL)
		}
	}

	for variable, value := range documented {
		t.Setenv(variable, " "+value+" ")
	}
	read := make(map[string]bool)
	for _, upstream := range upstreamsFromEnv() {
		read[upstream.BaseURL] = true
	}
	for variable, value := range documented {
		if !read[value] {
			t.Errorf("%s is not read: no upstream has the URL %s", variable, value)
		}
	}
	if len(read) != len(documented) {
		t.Errorf("the gateway has %d upstreams, the docs name %d variables", len(read), len(documented))
	}

	// The federation service comes before the VC service, so it serves the
	// protocols the two run when both are configured.
	names := make([]string, 0, len(documented))
	for _, upstream := range upstreamsFromEnv() {
		names = append(names, upstream.Name)
	}
	federation, vc := -1, -1
	for i, name := range names {
		switch name {
		case "federation":
			federation = i
		case "vc":
			vc = i
		}
	}
	if federation < 0 || vc < 0 || federation > vc {
		t.Errorf("upstream order = %v, want federation before vc", names)
	}
}
