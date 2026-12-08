package server

import (
	"context"
	"net/http"

	"identity-agent-core/avatar"
)

// maxPhotoBody bounds a request that carries a picture as base64 inside JSON:
// avatar.MaxSourceBytes raw is 4/3 of that encoded, plus room for the JSON
// around it. Derived from the bound package avatar applies to a picture, so
// the two move together.
const maxPhotoBody = (avatar.MaxSourceBytes+2)/3*4 + 64<<10

// maxCarriedPictureBody bounds a request in which another Identity Agent
// carries its picture as it keeps it, which may be a picture kept from before
// a picture was a small thumbnail: up to 12 MiB, 4/3 of that as base64, and
// the room around it. Such a picture is carried and never opened or kept here.
const maxCarriedPictureBody = 12<<20*4/3 + 64<<10

// signedBodyBounds are the routes whose signed body has a bound of its own in
// place of maxSignedBodyBytes, each at the bound its own handler applies: far
// more on the archive routes, and a picture's on the two that take one -- for a request
// that declares its digest (X-IA-Body-Digest), whose signature is therefore
// checked before any of the body is read. A request without the header gets
// maxSignedBodyBytes on every route. Keys are
// "METHOD pattern", as classify takes them. A route not listed gets the default.
var signedBodyBounds = map[string]int64{
	"POST /api/recovery/start":         maxRecoveryBody,
	"POST /api/recovery/verify":        maxRecoveryBody,
	"PUT /api/profile":                 maxPhotoBody,
	"POST /api/profile/avatar/stylize": maxPhotoBody,
}

type signedBodyBoundKey struct{}

// withSignedBodyBound records, on a request the gate has matched to pattern,
// how much of its body may be read once its signature has been checked.
func withSignedBodyBound(r *http.Request, pattern string) *http.Request {
	limit, ok := signedBodyBounds[r.Method+" "+pattern]
	if !ok {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), signedBodyBoundKey{}, limit))
}

// signedBodyBoundFor is the bound for r's route, as the gate recorded it, or
// the default for a request that never passed the gate. Applied by
// readTheBodyAgainst only, after the signature verified.
func signedBodyBoundFor(r *http.Request) int64 {
	if limit, ok := r.Context().Value(signedBodyBoundKey{}).(int64); ok {
		return limit
	}
	return maxSignedBodyBytes
}
