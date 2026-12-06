// Package cid registers the Data Integrity requirements: JSON-LD contexts and
// lossless processing (VC Data Integrity 1.0 Sections 2.4, 2.4.1 and 2.4.3)
// and verification methods (VC Data Integrity 1.0 Section 2.1, Controlled
// Identifiers v1.0 Sections 2.2 and 3.3).
package cid

import (
	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

func init() {
	const secured = "The conformance client secures no credential or presentation with a Data Integrity proof, so no captured exchange reaches "
	reasons := map[string][]string{
		secured + "JSON-LD processing.": {
			"DI-002", "DI-003", "DI-004", "DI-005", "DI-006",
		},
		secured + "verification method retrieval.": {
			"DI-001",
			"CID-001", "CID-002", "CID-003", "CID-004", "CID-005",
			"CID-006", "CID-007", "CID-008", "CID-009", "CID-010",
		},
	}
	for reason, ids := range reasons {
		for _, id := range ids {
			capture.Register(id, capture.Entry{
				Unavailable: map[conformance.ArtefactKind]string{
					conformance.KindPassing: reason,
					conformance.KindFailing: reason,
				},
			})
		}
	}
}
