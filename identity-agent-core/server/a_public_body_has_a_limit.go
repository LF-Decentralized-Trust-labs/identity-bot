package server

import (
	"net/http"

	"identity-agent-core/internal/boundedread"
)

// maxSignInStart bounds a request that starts a sign-in: an asset, an origin and
// a few names.
const maxSignInStart = 64 << 10

// publicBodyBounds are the public routes whose body may be larger than
// boundedread.Request, each at the bound its own handler applies, or at what an
// honest sender can send where the handler applies none. Every other
// route in publicRoutes gets boundedread.Request from the gate, whether or not
// its handler has a smaller bound of its own, so a route added later has one too.
// Keys are "METHOD pattern", as classify takes them.
var publicBodyBounds = map[string]int64{
	"POST /public/key-state": maxKeyStateBody,
	// It carries the person's picture, although this Identity Agent does not
	// record it from there.
	"POST /api/employees/invites/{token}/redeem":          maxCarriedPictureBody,
	"POST /api/sealed":                                    sealedMaxBody,
	"POST /api/signer/invites/{token}/redeem":             maxSignerRedeemBody,
	"POST /api/witness/tel/{issuer_aid}":                  4 << 20,
	"POST /api/backup/receive":                            maxArchiveUpload,
	"POST /api/provisioning/expect":                       maxRestoreRequest,
	"POST /api/pairing/replace":                           maxReplaceBody,
	"POST /api/restore/begin":                             maxRestoreArchive,
	"POST /api/restore/exchanges/{id}/rotation-signature": maxRestoreRequest,
	"POST /api/restore/approve":                           maxRestoreRequest,
	"POST /api/restore/decline":                           maxRestoreRequest,
	"POST /api/restore/cancel":                            maxRestoreRequest,
}

// limitPublicBody bounds what a request nobody has to sign can make a handler
// read, on the routes in publicRoutes. An add-on knows what its own public
// routes carry, and bounds them itself. One byte more than the bound is let
// through, so a handler with the same bound sees it and gives its own answer.
func limitPublicBody(w http.ResponseWriter, r *http.Request, pattern string) {
	route := r.Method + " " + pattern
	if _, ours := publicRoutes[route]; !ours {
		return
	}
	limit, larger := publicBodyBounds[route]
	if !larger {
		limit = boundedread.Request
	}
	boundedread.LimitRequest(w, r, limit+1)
}
