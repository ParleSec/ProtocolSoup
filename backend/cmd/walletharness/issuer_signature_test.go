package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
)

func (env *lookingGlassMatrixEnv) emptyWallet(t *testing.T) *walletMaterial {
	t.Helper()
	wallet, err := env.wallet.getOrCreateWallet("req:"+t.Name(), "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	return wallet
}

// TestOwnIssuerCredentialsAreVerifiedBeforeStorage proves the wallet checks the
// issuer signature of a credential its configured issuer returns, as it does
// for any other issuer: every format is stored when it verifies, and nothing is
// stored when it does not.
func TestOwnIssuerCredentialsAreVerifiedBeforeStorage(t *testing.T) {
	env := startLookingGlassMatrixEnv(t)

	for _, format := range []string{"dc+sd-jwt", "jwt_vc_json", "ldp_vc", credentialFormatMsoMdoc} {
		t.Run(format, func(t *testing.T) {
			wallet := env.emptyWallet(t)
			if _, err := env.wallet.issueCredentialForWallet(context.Background(), wallet, credentialSelectionOptions{CredentialFormat: format}); err != nil {
				t.Fatalf("issueCredentialForWallet: %v", err)
			}
			if len(wallet.Credentials) == 0 {
				t.Fatal("a verified credential must be stored")
			}
		})
	}

	t.Run("altered signature", func(t *testing.T) {
		source := env.emptyWallet(t)
		issued, err := env.wallet.issueCredentialForWallet(context.Background(), source, credentialSelectionOptions{CredentialFormat: "dc+sd-jwt"})
		if err != nil {
			t.Fatalf("issueCredentialForWallet: %v", err)
		}
		issuerJWT, disclosures, _ := strings.Cut(issued.CredentialJWT, "~")
		signingInput := issuerJWT[:strings.LastIndex(issuerJWT, ".")]
		forged := signingInput + "." + strings.Repeat("A", len(issuerJWT)-len(signingInput)-1) + "~" + disclosures

		issuerMetadata, err := env.wallet.resolveExternalIssuerMetadata(context.Background(), env.wallet.oid4vciIssuerAudience(), "")
		if err != nil {
			t.Fatalf("resolveExternalIssuerMetadata: %v", err)
		}
		authorizationServerMetadata, err := env.wallet.resolveExternalAuthorizationServerMetadata(context.Background(), issuerMetadata, "")
		if err != nil {
			t.Fatalf("resolveExternalAuthorizationServerMetadata: %v", err)
		}
		validate := env.wallet.issuedCredentialValidator(context.Background(), issuerMetadata, authorizationServerMetadata, "")
		if err := validate(issued.CredentialJWT, "dc+sd-jwt"); err != nil {
			t.Fatalf("the credential as issued: %v", err)
		}
		if _, err := env.wallet.storeIssuedCredentials(context.Background(), source, credentialResponseOf(forged), nil, issued.CredentialConfigID, "dc+sd-jwt", validate); err == nil || !strings.Contains(err.Error(), "validate issuer signature") {
			t.Fatalf("storeIssuedCredentials error = %v, want a refused signature", err)
		}
		for _, record := range source.Credentials {
			if record.CredentialJWT == forged {
				t.Fatal("a credential with an altered signature was stored")
			}
		}
	})

	t.Run("certificate under another root", func(t *testing.T) {
		unrelated, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams(env.baseURL + "/oid4vci"))
		if err != nil {
			t.Fatalf("GenerateIssuerPKI: %v", err)
		}
		trusted := env.wallet.mdocIssuerRoots
		env.wallet.mdocIssuerRoots = unrelated.TrustAnchors()
		defer func() { env.wallet.mdocIssuerRoots = trusted }()
		wallet := env.emptyWallet(t)
		if _, err := env.wallet.issueCredentialForWallet(context.Background(), wallet, credentialSelectionOptions{CredentialFormat: "dc+sd-jwt"}); err == nil || !strings.Contains(err.Error(), "validate issuer signature") {
			t.Fatalf("issueCredentialForWallet error = %v, want a refused issuer", err)
		}
		if len(wallet.Credentials) != 0 || wallet.CredentialJWT != "" {
			t.Fatal("a credential from an untrusted issuer certificate was stored")
		}
	})
}
