// Package cid registers the Data Integrity verification method requirements
// (VC Data Integrity 1.0 Section 2.1, Controlled Identifiers v1.0 Sections
// 2.2 and 3.3).
package cid

import (
	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

func init() {
	const reason = "The conformance client secures no credential or presentation with a Data Integrity proof, so no captured exchange reaches verification method retrieval."
	for _, id := range []string{
		"DI-001",
		"CID-001", "CID-002", "CID-003", "CID-004", "CID-005",
		"CID-006", "CID-007", "CID-008", "CID-009",
	} {
		capture.Register(id, capture.Entry{
			Unavailable: map[conformance.ArtefactKind]string{
				conformance.KindPassing: reason,
				conformance.KindFailing: reason,
			},
		})
	}
}
