package server

import "errors"

// runConsentedRequest runs rec's frozen request once through this Identity
// Agent's own router, marked as run on proof (withOwnerConsent), and gives
// back the handler's status and body. The caller holds the Ask's lock and has
// written it as executing.
//
// Stub in the skeleton commit; built in this file.
func (s *CoreServer) runConsentedRequest(rec *ownerConsentRecord, proof ownerConsentProof) (int, []byte, error) {
	return 0, nil, errors.New("running a consented request is not built yet")
}
