package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/go-chi/chi/v5"
)

// How long a person's sign-in to a utility app lets their browser's key speak
// for them (ADR-066, "How long a key speaks"). The owner of the utility app sets
// it, when the app is made or later, on their own device or from a computer
// they authorised (ADR-050 Amendment 11); nothing the utility app sends can. It
// is any whole number of seconds from MinSignInLifetime (ADR-072 Amendment 18). An
// asset that has not said, and every asset that is not a utility app, gets the
// default.

const (
	// DefaultSignInLifetime is how long a sign-in lasts at an asset whose owner
	// has not said: a working day.
	DefaultSignInLifetime = 12 * time.Hour
	// MinSignInLifetime is what it takes to get in. The time runs from the
	// person's approval, and a sign-in that ends before the page has asked how it
	// went lets nobody in. Measured until the page's first request is answered,
	// with an approval that just misses a page that asks every 1.5 seconds: 2
	// seconds, and 11 to 13 through a relay with a second added each way on every
	// line. The rest is for the end being given in whole seconds and for one call
	// that has to be sent again.
	MinSignInLifetime = 20 * time.Second
	// MaxSignInLifetime is a technical bound and no judgement of how long is
	// right: a hundred years of 365 days. A time.Duration ends at 292 years, and
	// past it a long time would wrap round to a short or a negative one.
	MaxSignInLifetime = 100 * 365 * 24 * time.Hour
	// MaxSignInLifetimeSeconds and MinSignInLifetimeSeconds are the two bounds in
	// seconds.
	MaxSignInLifetimeSeconds = int64(MaxSignInLifetime / time.Second)
	MinSignInLifetimeSeconds = int64(MinSignInLifetime / time.Second)

	// mostHoursBefore is the most a version that knows only
	// sign_in_lifetime_hours keeps or gives: thirty days.
	mostHoursBefore = 30 * 24
)

// ErrSignInLifetime is a lifetime the core will not keep.
var ErrSignInLifetime = fmt.Errorf("a sign-in lasts a whole number of seconds, from %d to %d (%s), or 0 for the default of %s",
	MinSignInLifetimeSeconds, MaxSignInLifetimeSeconds, SignInLifetimeInWords(MaxSignInLifetime), SignInLifetimeInWords(DefaultSignInLifetime))

// CheckSignInLifetimeSeconds says whether an owner may set this many seconds: 0
// (the default) or from MinSignInLifetimeSeconds to MaxSignInLifetimeSeconds.
func CheckSignInLifetimeSeconds(seconds int64) error {
	// Compared as a number of seconds, so a huge one cannot wrap round to a
	// short time.
	if seconds != 0 && (seconds < MinSignInLifetimeSeconds || seconds > MaxSignInLifetimeSeconds) {
		return ErrSignInLifetime
	}
	return nil
}

// CheckSignInLifetimeHours is CheckSignInLifetimeSeconds for whole hours, for a
// caller that says them.
func CheckSignInLifetimeHours(hours int) error {
	if hours < 0 || int64(hours) > MaxSignInLifetimeSeconds/3600 {
		return ErrSignInLifetime
	}
	return nil
}

// SignInLifetimeInWords is a sign-in's length as a person says it, in the
// largest unit it is a whole number of: "45 seconds", "36 hours", "1 year". A
// year is 365 days.
func SignInLifetimeInWords(d time.Duration) string {
	const day = 24 * time.Hour
	n, unit := int64(d/time.Second), "second"
	for _, u := range []struct {
		lasts time.Duration
		name  string
	}{{365 * day, "year"}, {day, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if d >= u.lasts && d%u.lasts == 0 {
			n, unit = int64(d/u.lasts), u.name
			break
		}
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// setSignInSeconds puts the time in the record, twice: in seconds, and in the
// hours a version that knows only those reads.
func (a *Asset) setSignInSeconds(seconds int64) {
	a.SignInLifetimeSeconds, a.SignInLifetimeHours = seconds, hoursBefore(seconds)
}

// hoursBefore is what a version that knows only whole hours is told of this
// many seconds: never more than they are, except under an hour, which it
// has no number for. Told 0 it would give the default of twelve hours, so it is
// told one, and is kept from signing anybody in (asAnOlderVersionReads).
func hoursBefore(seconds int64) int {
	if seconds <= 0 {
		return 0
	}
	return int(min(max(seconds/3600, 1), mostHoursBefore))
}

// signInSeconds is what the owner set, in seconds, or 0 where they have not
// said. The seconds count only beside the hours they were written with: other
// hours were set since by a version that knows no seconds, and mean here what
// they mean there.
func (a Asset) signInSeconds() int64 {
	n, h := a.SignInLifetimeSeconds, a.SignInLifetimeHours
	switch {
	case n > 0 && h == hoursBefore(n):
		return min(n, MaxSignInLifetimeSeconds)
	case h <= 0:
		return 0
	}
	return int64(min(h, mostHoursBefore)) * 3600
}

// SignInLifetime is how long a sign-in at this asset lets its key speak: the
// owner's setting for a utility app, and the default otherwise.
func (a Asset) SignInLifetime() time.Duration {
	if n := a.signInSeconds(); a.AssetType == "app" && n > 0 {
		return time.Duration(n) * time.Second
	}
	return DefaultSignInLifetime
}

// SignInLifetimeAnswer is the time as it is answered over HTTP. The hours are
// for a front end that knows no seconds: whole ones, rounded down, and one for
// anything shorter.
func (a Asset) SignInLifetimeAnswer() map[string]any {
	d := a.SignInLifetime()
	return map[string]any{
		"sign_in_lifetime_seconds": a.signInSeconds(),
		"effective_seconds":        int64(d / time.Second),
		"sign_in_lifetime_hours":   a.SignInLifetimeHours,
		"effective_hours":          max(int(d/time.Hour), 1),
	}
}

// ErrSignInLifetimeNotRecorded is a change refused because who made it could not
// be written down first.
var ErrSignInLifetimeNotRecorded = errors.New("the sign-in lifetime was not changed, because the change could not be recorded")

// ErrSignInsNotHeld is a change refused because the sign-ins already made could
// not be held to the time so far: a longer time could bring back one that ended.
var ErrSignInsNotHeld = errors.New("the sign-in lifetime was not changed")

// ErrSignInLifetimeNeedsFrontEnds is a length under an hour for a utility app that
// has not said which front ends it offers: an older version could not be kept
// from giving its sign-ins longer (asAnOlderVersionReads).
var ErrSignInLifetimeNeedsFrontEnds = errors.New("a sign-in can last less than an hour only once this utility app has said how it is used (its front ends)")

// SetSignInLifetime sets how long a sign-in at the utility app assetID lasts, in
// hours (SetSignInLifetimeSeconds for any other length); 0 returns it to the
// default. A shorter time counts at once, for sign-ins already made too; a
// longer one gives them nothing (Handler.HoldSignIns). It is for an add-on that
// makes a utility app for the owner, which says the time as the app is made, and
// records nothing: a later change comes through HandleSetSignInLifetime, which
// records who made it. A utility app's back end has no way to either.
func (h *Handler) SetSignInLifetime(assetID string, hours int) (*Asset, error) {
	if err := CheckSignInLifetimeHours(hours); err != nil {
		return nil, err
	}
	return h.SetSignInLifetimeSeconds(assetID, int64(hours)*3600)
}

// SetSignInLifetimeSeconds is SetSignInLifetime for any length, in seconds.
func (h *Handler) SetSignInLifetimeSeconds(assetID string, seconds int64) (*Asset, error) {
	return h.setSignInLifetime(assetID, seconds, func(Asset, time.Duration, time.Duration) (func(bool), error) {
		return func(bool) {}, nil
	})
}

// setSignInLifetime saves the time once record has written the change down, and
// tells what record gave back whether it was saved. The time it already has is
// no change: nothing is saved or recorded.
func (h *Handler) setSignInLifetime(assetID string, seconds int64,
	record func(a Asset, from, to time.Duration) (func(saved bool), error)) (*Asset, error) {
	if err := CheckSignInLifetimeSeconds(seconds); err != nil {
		return nil, err
	}
	frontEndsMu.Lock()
	defer frontEndsMu.Unlock()
	a, found, err := h.Store.GetAsset(assetID)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, ErrNotFound
	case a.AssetType != "app":
		return nil, ErrNotAnApp
	case a.signInSeconds() == seconds:
		return &a, nil
	case seconds > 0 && seconds < 3600 && !a.FrontEndsAreDeclared():
		return nil, ErrSignInLifetimeNeedsFrontEnds
	}
	if err := h.holdSignIns(assetID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignInsNotHeld, err)
	}
	from := a.SignInLifetime()
	a.setSignInSeconds(seconds)
	a.UpdatedAt = time.Now().UTC()
	saved, err := record(a, from, a.SignInLifetime())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignInLifetimeNotRecorded, err)
	}
	err = h.Store.UpsertAsset(a)
	saved(err == nil)
	if err != nil {
		return nil, err
	}
	// Each use is held to the time just saved whether or not this succeeds, and
	// the next change holds them again before it is made.
	_ = h.holdSignIns(assetID)
	return &a, nil
}

func (h *Handler) holdSignIns(assetID string) error {
	if h.HoldSignIns == nil {
		return nil
	}
	return h.HoldSignIns(assetID)
}

// HandleSetSignInLifetime sets how long a sign-in at a utility app lasts.
// PUT /api/assets/{id}/sign-in-lifetime {"sign_in_lifetime_seconds": 5400}, or
// {"sign_in_lifetime_hours": 720} from a front end that knows only hours; never
// both. For the owner and a computer they authorised. Who changed it, from what
// to what, is recorded first (RecordSignInLifetime); a change that cannot be
// recorded is not made.
func (h *Handler) HandleSetSignInLifetime(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Seconds *int64 `json:"sign_in_lifetime_seconds"`
		Hours   *int   `json:"sign_in_lifetime_hours"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	var seconds int64
	switch {
	case err != nil || (body.Seconds == nil) == (body.Hours == nil):
		err = ErrSignInLifetime
	case body.Seconds != nil:
		seconds = *body.Seconds
	default:
		err = CheckSignInLifetimeHours(*body.Hours)
		seconds = int64(*body.Hours) * 3600
	}
	var a *Asset
	if err == nil {
		a, err = h.setSignInLifetime(chi.URLParam(r, "id"), seconds,
			func(a Asset, from, to time.Duration) (func(bool), error) {
				if h.RecordSignInLifetime == nil {
					return nil, errors.New("there is no record to write it in")
				}
				return h.RecordSignInLifetime(r, a, from, to)
			})
	}
	switch {
	case errors.Is(err, ErrSignInLifetime), errors.Is(err, ErrSignInLifetimeNeedsFrontEnds):
		h.writeJSON(w, map[string]string{"error": "bad request: " + err.Error()}, http.StatusBadRequest)
	case errors.Is(err, ErrNotFound):
		h.writeJSON(w, map[string]string{"error": "not found"}, http.StatusNotFound)
	case errors.Is(err, ErrNotAnApp):
		h.writeJSON(w, map[string]string{"error": "only a utility app's sign-in lifetime is set; every other asset's is the default"}, http.StatusBadRequest)
	case errors.Is(err, ErrSignInLifetimeNotRecorded):
		log.Printf("[identity-agent-core] %v", err)
		h.writeJSON(w, map[string]string{"error": ErrSignInLifetimeNotRecorded.Error()}, http.StatusServiceUnavailable)
	case err != nil:
		h.writeJSON(w, map[string]string{"error": "the sign-in lifetime could not be saved"}, http.StatusInternalServerError)
	default:
		h.writeJSON(w, a.SignInLifetimeAnswer(), http.StatusOK)
	}
}

// ---- going back to an older version ---------------------------------------

// signInClosedBefore is kept with an asset whose sign-ins last under an hour,
// and says what its front-end switches really are.
type signInClosedBefore struct {
	FrontEndsOff []string `json:"front_ends_off"`
}

// asAnOlderVersionReads is the asset as it is written to disk. A version that
// knows only whole hours has none for a sign-in of under an hour, and the least
// it gives, one hour, is longer than the owner chose. So the record it finds
// says that the front ends whose sign-ins lapse are switched off: it signs
// nobody in there until the owner switches one on, on a screen that says an
// hour. The real switches are beside it, where this version finds them
// (asThisVersionReads). An installed app whose key must be in hardware is left
// as it is: its sign-in does not lapse.
func (a Asset) asAnOlderVersionReads() Asset {
	if n := a.signInSeconds(); a.AssetType != "app" || n <= 0 || n >= 3600 {
		return a
	}
	a.SignInClosedBefore = &signInClosedBefore{FrontEndsOff: a.FrontEndsOff}
	off := []string{}
	for _, k := range a.DeviceFrontEnds {
		if containsKind(a.FrontEndsOff, k) || k != FrontEndInstalledApp || !a.RequireHardwareKey {
			off = append(off, k)
		}
	}
	sort.Strings(off)
	a.FrontEndsOff = off
	return a
}

// asThisVersionReads undoes asAnOlderVersionReads. A record an older version has
// saved since no longer says what the switches were, so what it says stands.
func (a Asset) asThisVersionReads() Asset {
	if c := a.SignInClosedBefore; c != nil {
		a.FrontEndsOff, a.SignInClosedBefore = c.FrontEndsOff, nil
	}
	return a
}
