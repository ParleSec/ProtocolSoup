package main

// credential_instances.go is the wallet's use policy for the Credential
// instances it holds.
//
// OpenID4VP 1.0 Section 15.5: "the Issuer signature on a Credential or the
// public key a Credential is bound to, can provide a Verifier with a way to
// link the Credential across different Presentations or sessions. In order to
// avoid such linking, a Wallet can use multiple instances of a Credential,
// each with unique Issuer signatures and associated public keys", and "a
// Wallet can use an issued Credential instance only once in a Presentation to
// a specific Verifier, before discarding the Credential, thus avoiding linking
// on the above basis ever occurring".
//
// The wallet applies that to the instances of a batch (OpenID4VCI 1.0 Section
// 15.4.1: "Issue a batch of Credentials with the same Credential Dataset to
// facilitate the use of a unique Credential per presentation or per
// Verifier"): each is presented once and then discarded together with its
// key. A Credential whose Credential Response held no other is the wallet's
// only instance, so it is kept and presented again.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
)

const credentialInstanceReference = "OpenID4VP 1.0 Section 15.5"

// authorizationResponseTransitError is a failure of the HTTP exchange that
// carries the Authorization Response. The wallet cannot tell whether a request
// that failed in transit reached the Verifier, so it counts the presented
// instance as presented.
type authorizationResponseTransitError struct {
	cause error
}

func (e *authorizationResponseTransitError) Error() string {
	return fmt.Sprintf("upstream request failed: %v", e.cause)
}

func (e *authorizationResponseTransitError) Unwrap() error {
	return e.cause
}

// presentedInstance is what became of the Credential instance a presentation
// used.
type presentedInstance struct {
	// Presented is the instance as it was stored when the wallet presented it.
	Presented walletCredentialMaterial
	Events    []walletLifecycleEvent
	// Report is the credential_instance member of the wallet's response.
	Report map[string]interface{}
}

// addTo puts the report into a response body.
func (instance *presentedInstance) addTo(response map[string]interface{}) {
	if instance == nil || response == nil || len(instance.Report) == 0 {
		return
	}
	response["credential_instance"] = instance.Report
}

// presentToVerifier sends the Authorization Response for the wallet's active
// Credential and then applies the use policy to that instance. The instance
// is returned whenever the response was sent, also when the exchange failed
// in transit.
func (s *walletHarnessServer) presentToVerifier(
	ctx context.Context,
	wallet *walletMaterial,
	requestContext *resolvedRequestContext,
	vpToken string,
	lookingGlassSessionID string,
) (int, interface{}, *presentedInstance, error) {
	presented := walletActiveCredential(wallet, "")
	if wallet != nil && strings.TrimSpace(presented.CredentialJWT) != strings.TrimSpace(wallet.CredentialJWT) {
		// The active Credential has no stored record, so there is no
		// instance to settle; report what the wallet presented.
		presented = walletCredentialMaterial{
			CredentialJWT:             wallet.CredentialJWT,
			Format:                    wallet.CredentialFormat,
			CredentialConfigurationID: wallet.CredentialConfigurationID,
		}
	}
	upstreamStatus, upstreamBody, err := s.submitToVerifier(ctx, wallet, requestContext, vpToken, lookingGlassSessionID)
	var transitErr *authorizationResponseTransitError
	if err != nil && !errors.As(err, &transitErr) {
		return 0, nil, nil, err
	}
	instance := s.settlePresentedInstance(ctx, wallet, presented, lookingGlassSessionID)
	return upstreamStatus, upstreamBody, instance, err
}

// settlePresentedInstance applies the use policy to an instance the wallet has
// just presented: an instance of a batch is discarded, and when it was the
// last one the wallet asks the Issuer for more.
func (s *walletHarnessServer) settlePresentedInstance(
	ctx context.Context,
	wallet *walletMaterial,
	presented walletCredentialMaterial,
	lookingGlassSessionID string,
) *presentedInstance {
	instance := &presentedInstance{Presented: presented}
	if wallet == nil {
		return instance
	}
	credentialID := strings.TrimSpace(presented.CredentialID)
	if _, held := wallet.Credentials[credentialID]; !held || credentialID == "" {
		return instance
	}
	report := map[string]interface{}{
		"credential_id": credentialID,
		"rfc_reference": credentialInstanceReference,
	}
	if presented.HolderKeyThumbprint != "" {
		report["holder_key_thumbprint"] = presented.HolderKeyThumbprint
	}
	instance.Report = report
	if presented.BatchID == "" {
		report["single_use"] = false
		report["discarded"] = false
		report["reason"] = "the Credential Response that carried this Credential held no other, so it is the wallet's only instance and is presented again"
		instance.Events = append(instance.Events, newWalletEvent("credential_instance", "Credential Instance Kept", copyReport(report)))
		return instance
	}

	remaining := discardCredentialInstance(wallet, credentialID)
	report["single_use"] = true
	report["discarded"] = true
	report["batch_id"] = presented.BatchID
	report["unused_instances_remaining"] = remaining
	instance.Events = append(instance.Events, newWalletEvent("credential_instance", "Credential Instance Discarded", copyReport(report)))
	if remaining > 0 {
		return instance
	}

	refresh := wallet.Refresh[presented.BatchID]
	delete(wallet.Refresh, presented.BatchID)
	topUp := map[string]interface{}{"rfc_reference": "OpenID4VCI 1.0 Section 14.5"}
	report["top_up"] = topUp
	if refresh == nil {
		topUp["requested"] = false
		topUp["reason"] = "the wallet holds neither an Access Token nor a Refresh Token for this Credential; OpenID4VCI 1.0 Section 14.5: \"A Credential needs to be reissued if the Wallet does not have a valid Access Token or a valid Refresh Token.\""
		instance.Events = append(instance.Events, newWalletEvent("credential_instance", "No Unused Credential Instance Remains", copyReport(topUp)))
		return instance
	}
	topUp["requested"] = true
	result, rotated, err := s.requestRefreshedCredentials(ctx, wallet, refresh, lookingGlassSessionID)
	if err != nil {
		topUp["completed"] = false
		topUp["error"] = err.Error()
		instance.Events = append(instance.Events, newWalletEvent("credential_instance", "Credential Instance Top-Up Failed", copyReport(topUp)))
		return instance
	}
	rememberCredentialRefresh(wallet, refresh)
	if notifyErr := s.notifyCredentialAccepted(ctx, result.IssuedCredential, lookingGlassSessionID); notifyErr != nil {
		log.Printf("wallet harness: credential notification failed after top-up: %v", notifyErr)
	}
	active := walletActiveCredential(wallet, "")
	topUp["completed"] = true
	topUp["refresh_token_rotated"] = rotated
	topUp["credential_id"] = active.CredentialID
	topUp["unused_instances"] = len(credentialInstances(wallet, active))
	if active.BatchID != "" {
		topUp["batch_id"] = active.BatchID
	}
	instance.Events = append(instance.Events, newWalletEvent("credential_instance", "Credential Instances Topped Up", copyReport(topUp)))
	return instance
}

// credentialInstances lists the stored instances a Credential belongs with:
// the Credentials of its batch, or the Credential alone. They are ordered by
// credential ID.
func credentialInstances(wallet *walletMaterial, record walletCredentialMaterial) []walletCredentialMaterial {
	if wallet == nil {
		return nil
	}
	instances := make([]walletCredentialMaterial, 0, 1)
	for _, other := range wallet.Credentials {
		if other.CredentialID == record.CredentialID || (record.BatchID != "" && other.BatchID == record.BatchID) {
			instances = append(instances, other)
		}
	}
	sort.Slice(instances, func(i, j int) bool { return instances[i].CredentialID < instances[j].CredentialID })
	return instances
}

// discardCredentialInstance deletes a presented instance of a batch together
// with the proof key it was bound to, and returns how many instances of the
// batch remain. When the discarded instance was the active Credential, another
// instance of the batch becomes active; when none remains, the wallet has no
// active Credential.
func discardCredentialInstance(wallet *walletMaterial, credentialID string) int {
	if wallet == nil {
		return 0
	}
	record, found := wallet.Credentials[credentialID]
	if !found {
		return 0
	}
	delete(wallet.Credentials, credentialID)
	dropUnboundProofKeys(wallet)
	remaining := credentialInstances(wallet, walletCredentialMaterial{BatchID: record.BatchID})
	if strings.TrimSpace(wallet.CredentialID) == strings.TrimSpace(credentialID) {
		if len(remaining) > 0 {
			activateWalletCredential(wallet, remaining[0])
		} else {
			activateWalletCredential(wallet, walletCredentialMaterial{})
		}
	}
	return len(remaining)
}

// dropUnboundProofKeys deletes the batch proof keys no stored Credential is
// bound to.
func dropUnboundProofKeys(wallet *walletMaterial) {
	if wallet == nil {
		return
	}
	for thumbprint := range wallet.ProofKeys {
		bound := false
		for _, record := range wallet.Credentials {
			if record.HolderKeyThumbprint == thumbprint {
				bound = true
				break
			}
		}
		if !bound {
			delete(wallet.ProofKeys, thumbprint)
		}
	}
}

func copyReport(report map[string]interface{}) map[string]interface{} {
	copied := make(map[string]interface{}, len(report))
	for name, value := range report {
		copied[name] = value
	}
	return copied
}
