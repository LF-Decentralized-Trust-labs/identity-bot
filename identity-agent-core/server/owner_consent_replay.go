package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
)

// runConsentedRequest runs rec's frozen request once through this Identity
// Agent's own router, marked as run on proof (withOwnerConsent), and gives
// back the handler's status and body. The caller holds the Ask's lock and has
// written it as executing.
//
// It is the sealed transport's replay (sealed_transport.go) with a different
// mark: a request this process builds, from bytes it froze itself, served by
// the same router and the same gate as any other. Nothing about it comes from
// the caller of the callback: not a header, not the body, not the address. The
// gate admits it as the owner's only for the context value and the in-process
// address together (ownerConsentProofOf), and only after checking that the
// consent names this request (theConsentNamesThisRequest).
//
// The request carries no header that says who anybody is. X-IA-Body-Digest is
// the digest frozen with the request, which is also the one the owner signed,
// so the gate reads the body against it exactly as it reads the body of an
// owner's signed request, at the bound the route has for one.
func (s *CoreServer) runConsentedRequest(rec *ownerConsentRecord, proof ownerConsentProof) (int, []byte, error) {
	if rec == nil {
		return 0, nil, fmt.Errorf("there is no request to run")
	}
	if s.router == nil {
		return 0, nil, fmt.Errorf("this Identity Agent has no router to run the request through")
	}
	if proof.AskDigest == "" || proof.AskDigest != rec.ID {
		return 0, nil, fmt.Errorf("the consent is for another Ask than the one being run")
	}
	method := strings.ToUpper(rec.Method)
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return 0, nil, fmt.Errorf("a request with method %q is not one an owner consents to", rec.Method)
	}
	if !strings.HasPrefix(rec.Path, "/api/") {
		return 0, nil, fmt.Errorf("the request's path is not under /api/")
	}
	if rec.BodyDigest == "" {
		return 0, nil, fmt.Errorf("the request carries no digest of its body")
	}

	// http.NewRequest rather than httptest.NewRequest, which panics on a
	// target it cannot parse: a frozen path is checked when it is frozen, and
	// one that still does not parse here is refused, not a crash.
	req, err := http.NewRequestWithContext(context.Background(), method, rec.Path, bytes.NewReader(rec.Body))
	if err != nil {
		return 0, nil, fmt.Errorf("the frozen request cannot be built: %w", err)
	}
	req.RequestURI = rec.Path
	if len(rec.Body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(headerBodyDigest, rec.BodyDigest)
	req = withOwnerConsent(req, proof)

	out := httptest.NewRecorder()
	s.router.ServeHTTP(out, req)
	return out.Code, out.Body.Bytes(), nil
}
