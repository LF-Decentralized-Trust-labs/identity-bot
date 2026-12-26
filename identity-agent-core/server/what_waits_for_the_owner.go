package server

import (
	"log"
	"net/http"
	"sort"
	"time"

	"identity-agent-core/internal/jsonreply"
)

// The organisation's half of requests that reach a person without a code to
// scan: it answers its owner's device, which asks what waits.

// maxOwnerConsentsListed is the most Asks one answer lists, the newest first.
const maxOwnerConsentsListed = 50

// ownerConsentsWaiting is the answer to GET /api/owner-consents: the token of
// each Ask still waiting for the owner, and nothing of what it asks. The
// owner's device reads the signed Ask by its token, so this list can neither
// put words in front of the owner nor send their device anywhere.
type ownerConsentsWaiting struct {
	Waiting []string `json:"waiting"`
}

// handleWhatWaitsForTheOwner is GET /api/owner-consents, for the owner alone.
// The gate refuses a controller before this (controllerOwnerOnly); an AI
// agent's token and a utility app are refused here as they are there.
func (s *CoreServer) handleWhatWaitsForTheOwner(w http.ResponseWriter, r *http.Request) {
	if _, isController := TheControllerThatAsked(r); isController || !theGateAdmittedTheOwner(r) {
		denyAuthorization(w, "only the owner may list what waits for the owner")
		return
	}
	keyState, err := readOwnKeyState(s)
	if err != nil {
		log.Printf("[owner-consent] what waits for the owner cannot be listed: %v", err)
		jsonError(w, "this Identity Agent's key state cannot be read", http.StatusServiceUnavailable)
		return
	}
	now := time.Now().UTC()
	rests := s.asksRestOn(keyState)
	var open []ownerConsentRecord
	err = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for _, rec := range q.records {
			if state, _ := outcomeUnder(rec, now, rests); state == ownerConsentPending {
				open = append(open, ownerConsentRecord{Token: rec.Token, Created: rec.Created})
			}
		}
		return nil
	})
	if err != nil {
		jsonError(w, "the requests to the owner cannot be read", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Created.After(open[j].Created) })
	if len(open) > maxOwnerConsentsListed {
		open = open[:maxOwnerConsentsListed]
	}
	out := ownerConsentsWaiting{Waiting: make([]string, 0, len(open))}
	for _, rec := range open {
		out.Waiting = append(out.Waiting, rec.Token)
	}
	jsonreply.Write(w, http.StatusOK, out)
}
