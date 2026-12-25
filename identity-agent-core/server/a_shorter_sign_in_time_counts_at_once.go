package server

import (
	"errors"
	"log"
	"time"
)

// A shorter time counts at once, also for whoever is signed in (ADR-066, "How
// long a key speaks"; ADR-072 Amendment 18). A key speaks until the earlier of
// the end its approval gave it and its approval plus the time the asset gives
// sign-ins now. A longer time gives nothing to a sign-in already made: the
// person's approval was for the shorter one.
//
// Every reading of the record holds each key to that (browserKeys.load), so no
// caller can forget to. When the time is changed, the records themselves are
// brought down to it as well (holdSignIns): an end only ever moves earlier, so
// a sign-in that has ended stays ended when the time is lengthened again, and
// an earlier version, which reads only the end, finds the earlier one.

// hold brings each record's end down to what its asset gives now, and says
// whether a time of approval was set, which is to be saved: in a record made by
// a version that kept none, and in one approved while this computer's clock was
// ahead. That one is counted from now, whether the clock was put right before
// the time was changed or after. An asset that cannot be read, or is gone, holds
// nothing here: it admits nobody (assetStillStands).
func (b *browserKeys) hold(all map[string]browserKeyRecord, now time.Time) (dated bool) {
	if b.lasts == nil {
		return false
	}
	type answer struct {
		lasts time.Duration
		ok    bool
	}
	given := map[string]answer{}
	for k, r := range all {
		if r.Until.IsZero() {
			continue // it speaks until it is ended: no time is given to it
		}
		g, asked := given[r.Asset]
		if !asked {
			g.lasts, g.ok = b.lasts(r.Asset)
			given[r.Asset] = g
		}
		if !g.ok {
			continue
		}
		if r.Approved.IsZero() {
			r.Approved, dated = approvedNoLaterThan(r.Until, g.lasts, now), true
		}
		if r.Approved.After(now) {
			r.Until = now.Add(r.Until.Sub(r.Approved)) // no longer than it was given
			r.Approved, dated = now, true
		}
		if end := r.Approved.Add(g.lasts); end.Before(r.Until) {
			r.Until = end
		}
		all[k] = r
	}
	return dated
}

// approvedNoLaterThan is when a sign-in kept with no time of approval is taken
// to have been approved. The time was not changed since the approval in the
// ordinary case, and then this is exact. An end further off than the asset
// gives now shows that the sign-in was given longer than that; when it was
// approved cannot be known, so it is taken to be over.
func approvedNoLaterThan(until time.Time, lasts time.Duration, now time.Time) time.Time {
	approved := until.Add(-lasts)
	if approved.After(now) {
		return now.Add(-lasts)
	}
	return approved
}

// holdTo writes the ends hold gives the asset's records, and removes those that
// are over. Their back ends are told, as for any other ending.
func (b *browserKeys) holdTo(asset string, now time.Time) error {
	browserKeysLock.Lock()
	defer browserKeysLock.Unlock()
	all, err := b.load(now)
	if err != nil {
		return err
	}
	any := false
	var gone []browserKeyRecord
	for k, r := range all {
		if r.Asset != asset || r.Until.IsZero() {
			continue
		}
		any = true
		if !r.liveAt(now) {
			delete(all, k)
			gone = append(gone, r)
		}
	}
	if !any {
		return nil
	}
	if err := b.save(all); err != nil {
		return err
	}
	b.tell(gone)
	return nil
}

// oldestSignIn is when the longest-standing sign-in that lapses was approved,
// of those that still speak at the asset; false when there is none.
func (b *browserKeys) oldestSignIn(asset string, now time.Time) (time.Time, bool) {
	browserKeysLock.Lock()
	defer browserKeysLock.Unlock()
	all, err := b.load(now)
	if err != nil {
		return time.Time{}, false
	}
	var oldest time.Time
	for _, r := range all {
		if r.Asset == asset && !r.Until.IsZero() && r.liveAt(now) && (oldest.IsZero() || r.Approved.Before(oldest)) {
			oldest = r.Approved
		}
	}
	return oldest, !oldest.IsZero()
}

// signInLastsNow is how long the asset gives a sign-in now; false when that
// cannot be read.
func (s *CoreServer) signInLastsNow(assetID string) (time.Duration, bool) {
	if s.assetHandler == nil || s.assetHandler.Store == nil {
		return 0, false
	}
	a, found, err := s.assetHandler.Store.GetAsset(assetID)
	if err != nil || !found {
		return 0, false
	}
	return a.SignInLifetime(), true
}

// holdSignIns is asset.Handler.HoldSignIns.
func (s *CoreServer) holdSignIns(assetID string) error {
	if err := s.browserKeys().holdTo(assetID, time.Now()); err != nil {
		log.Printf("[identity-agent-core] the sign-ins at %s could not be brought to how long one lasts: %v", assetID, err)
		return errors.New("the sign-ins already made could not be read or saved")
	}
	return nil
}
