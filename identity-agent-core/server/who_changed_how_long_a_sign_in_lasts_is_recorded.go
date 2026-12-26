package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/activitylog"
	"identity-agent-core/asset"
	"identity-agent-core/permission"
)

// How long a sign-in at a utility app lasts may be changed by the owner and by
// a computer they authorised (ADR-050 Amendment 11), so each change is written
// to the signed activity log with who made it. The owner and an authorised
// computer read it there, and the latest one with the setting itself.

// signInLifetimeChange is the capability id of the log's rows for a change, and
// governanceExecutor the kind of row they are: nothing an AI agent calls is
// written as that kind.
const (
	signInLifetimeChange = "asset.sign_in_lifetime.set"
	governanceExecutor   = "governance"
)

// recordSignInLifetime writes the row that says who is changing how long a
// sign-in at a lasts, from what to what, before it is changed, and fails when
// the row cannot be written. What it returns writes the second row, saying
// whether the change was then saved.
func (s *CoreServer) recordSignInLifetime(r *http.Request, a asset.Asset, from, to time.Duration) (func(bool), error) {
	if s.ActivityLog == nil {
		return nil, errors.New("the activity log is not open")
	}
	before, after := asset.SignInLifetimeInWords(from), asset.SignInLifetimeInWords(to)
	asked := map[string]any{"asset": a.ID, "from": before, "to": after}
	who := permission.CallerContext{
		CorrelationID: a.ID,
		Reason:        clampWhy(fmt.Sprintf("a sign-in to %s lasts %s instead of %s", a.DisplayName, after, before)),
	}
	if computer, ok := TheControllerThatAsked(r); ok {
		who.CallerAID, who.Transport = computer.ControllerAID, "controller"
		asked["computer_name"] = clipName(computer.Label)
	} else {
		who.CallerAID, who.Transport = s.OwnerRootAID(), "owner"
		if signed, ok := r.Context().Value(theOwnerWhoSignedKey{}).(OwnerAuthority); ok {
			who.CallerAID = signed.AID // one of several owners is named, too
		} else if oa, err := s.ownerAuthority(); err == nil && oa != nil {
			who.CallerAID = oa.AID
		}
	}
	args, err := json.Marshal(asked)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	intent, err := s.ActivityLog.RecordIntent(who, signInLifetimeChange, governanceExecutor, args, start)
	if err != nil {
		return nil, err
	}
	return func(saved bool) {
		status := "ok"
		if !saved {
			status = "error"
		}
		// A row that cannot be written is logged by RecordInvocationDetail; the
		// first one already says who changed what.
		s.ActivityLog.RecordInvocationDetail(who, signInLifetimeChange, governanceExecutor, args, status, start,
			activitylog.EventDetail{IntentEventID: intent})
	}, nil
}

// clipName is a computer's name as a row keeps it, cut on a character boundary
// so that the log's own shortening never cuts it.
func clipName(name string) string {
	const most = 100
	if len(name) > most {
		name = strings.ToValidUTF8(name[:most], "")
	}
	return name
}

// nameInTheRow is the computer's name kept in the row's arguments, which the
// log writes in the order of their names. Only the two times come after it, so
// the last " from=" ends it, whatever the name holds; in a row written when the
// times were whole hours, the last " from_hours=" does.
func nameInTheRow(argsPreview string) string {
	_, rest, _ := strings.Cut(argsPreview, " computer_name=")
	if end := max(strings.LastIndex(rest, " from="), strings.LastIndex(rest, " from_hours=")); end >= 0 {
		return rest[:end]
	}
	return ""
}

// signInLifetimeChangedBy is the latest change to how long a sign-in lasts.
type signInLifetimeChangedBy struct {
	At string `json:"at"`
	// Computer is the authorised computer that made it, and ComputerName what
	// the owner calls it, or called it when it made the change if it is no
	// longer authorised. Empty for the owner.
	Computer     string `json:"computer,omitempty"`
	ComputerName string `json:"computer_name,omitempty"`
}

// handleReadSignInLifetime says how long a sign-in at a utility app lasts, who
// changed it last where the log says, and whether an authorised computer may
// change it. A front end on such a computer asks here before it offers the
// change: an Identity Agent that has no such route refuses it.
// GET /api/assets/{id}/sign-in-lifetime
func (s *CoreServer) handleReadSignInLifetime(w http.ResponseWriter, r *http.Request) {
	a, found, err := s.assetHandler.Store.GetAsset(chi.URLParam(r, "id"))
	switch {
	case err != nil:
		jsonError(w, "the sign-in lifetime could not be read", http.StatusInternalServerError)
		return
	case !found:
		jsonError(w, "not found", http.StatusNotFound)
		return
	case a.AssetType != "app":
		jsonError(w, "only a utility app's sign-in lifetime is set; every other asset's is the default", http.StatusBadRequest)
		return
	}
	_, closed := isOwnerOnly(http.MethodPut, "/api/assets/{id}/sign-in-lifetime")
	answer := a.SignInLifetimeAnswer()
	answer["controller_may_set"] = !closed
	// A front end offers other lengths than whole hours to thirty days only where
	// these are said: an Identity Agent that does not say them keeps no others.
	answer["shortest_seconds"] = asset.MinSignInLifetimeSeconds
	answer["longest_seconds"] = asset.MaxSignInLifetimeSeconds
	// A shorter time counts at once, for whoever is signed in too, from their
	// approval. The oldest approval says whether a time would sign anybody out as
	// it is saved; it names nobody. A front end that is not told this is at an
	// Identity Agent that leaves sign-ins already made as they are.
	answer["shorter_counts_at_once"] = true
	if oldest, any := s.browserKeys().oldestSignIn(a.ID, time.Now()); any {
		answer["oldest_sign_in"] = oldest.UTC().Format(time.RFC3339)
	}
	// The setting is answered whether or not the log can be.
	if last, err := s.whoChangedSignInLifetimeLast(a.ID); err != nil {
		log.Printf("[identity-agent-core] who last changed how long a sign-in at %s lasts could not be read: %v", a.ID, err)
	} else if last != nil {
		answer["last_change"] = last
	}
	writeJSON(w, answer)
}

// whoChangedSignInLifetimeLast is the latest change the log holds for the
// utility app, or nil. A change whose second row is missing counts: the first
// is written only for a change about to be saved.
func (s *CoreServer) whoChangedSignInLifetimeLast(assetID string) (*signInLifetimeChangedBy, error) {
	if s.ActivityLog == nil {
		return nil, nil
	}
	rows, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{
		CapabilityID: signInLifetimeChange, CorrelationID: assetID, ExecutorType: governanceExecutor})
	if err != nil {
		return nil, err
	}
	notSaved := map[int64]bool{}
	for _, row := range rows {
		if row.ResultStatus == "error" {
			notSaved[row.IntentEventID] = true
			continue
		}
		if notSaved[row.ID] {
			continue
		}
		last := &signInLifetimeChangedBy{At: row.TS}
		if row.Transport == "controller" {
			last.Computer, last.ComputerName = row.CallerAID, nameInTheRow(row.ArgsPreview)
			if g, ok, err := s.controllers().Get(row.CallerAID); err == nil && ok {
				last.ComputerName = g.Label
			}
		}
		return last, nil
	}
	return nil, nil
}
