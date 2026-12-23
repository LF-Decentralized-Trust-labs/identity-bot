package watcher

import (
	"context"
	"errors"
	"testing"
)

var errUnreadable = errors.New("the store cannot be read")

// unreadable is a store whose one named read fails.
type unreadable struct {
	Store
	read string
}

func (s *unreadable) getFirstSeen(aid string, seq int) (*FirstSeenRecord, error) {
	if s.read == "first seen" {
		return nil, errUnreadable
	}
	return s.Store.getFirstSeen(aid, seq)
}

func (s *unreadable) getSeenLog(aid string) ([][]byte, error) {
	if s.read == "kept log" {
		return nil, errUnreadable
	}
	return s.Store.getSeenLog(aid)
}

func (s *unreadable) listDuplicityAlerts(aid string) ([]DuplicityAlert, error) {
	if s.read == "alerts" {
		return nil, errUnreadable
	}
	return s.Store.listDuplicityAlerts(aid)
}

func (s *unreadable) getContactCheck(aid string) (*ContactCheck, error) {
	if s.read == "last check" {
		return nil, errUnreadable
	}
	return s.Store.getContactCheck(aid)
}

func (s *unreadable) GetConfig(key string) (string, error) {
	if s.read == key {
		return "", errUnreadable
	}
	return s.Store.GetConfig(key)
}

// What a check reads from the store may be the very thing that refuses the log
// presented. So whichever read fails, the check is not completed, which its
// caller refuses the log for, and is never one that found nothing.
func TestACheckWhoseStoreCannotBeReadIsNotCompleted(t *testing.T) {
	for _, read := range []string{"first seen", "kept log", "alerts", "default_l2_url", configStandingWatchers, "l2_signer_aids"} {
		t.Run(read, func(t *testing.T) {
			honest, _ := twoHistories(t)
			trusted := newTestWatcherKey(1)
			ws, _ := migratedWatcher(t)
			if err := setStanding(ws, aWatcherHolding(t, &trusted, honest).URL); err != nil {
				t.Fatal(err)
			}
			if err := ws.SetTrustedL2Signers([]string{trusted.aid}); err != nil {
				t.Fatal(err)
			}
			client := clientTrusting(trusted)
			client.TrustedSigners = ws.trustedL2Signers // the owner's own list, read from the store
			ws.L2 = client
			if res := verifying(t, ws, honest); !res.OK {
				t.Fatalf("control: the log did not pass with a store that reads: %+v", res)
			}

			readable := ws.Store
			ws.Store = &unreadable{Store: readable, read: read}
			res, err := ws.VerifyKel(context.Background(), presenting(t, honest, SourceOOBI))
			if !errors.Is(err, errUnreadable) {
				t.Fatalf("the check was completed as %+v, with error %v", res, err)
			}

			ws.Store = readable
			if res := verifying(t, ws, honest); !res.OK {
				t.Fatalf("the log did not pass once the store read again: %+v", res)
			}
		})
	}
}

// A fork the kept log proves is kept even where the watchers to ask cannot be
// read, so the fault does not cost the proof.
func TestAProvenForkIsKeptWhenTheWatchersCannotBeRead(t *testing.T) {
	for _, read := range []string{"default_l2_url", configStandingWatchers, "l2_signer_aids"} {
		ws, _ := migratedWatcher(t)
		honest, rival := twoHistories(t)
		trusted := newTestWatcherKey(1)
		if err := setStanding(ws, aWatcherHolding(t, &trusted, honest).URL); err != nil {
			t.Fatal(err)
		}
		client := clientTrusting(trusted)
		client.TrustedSigners = ws.trustedL2Signers
		ws.L2 = client
		verifying(t, ws, honest)
		readable := ws.Store
		ws.Store = &unreadable{Store: readable, read: read}
		if res := verifying(t, ws, rival); !res.Duplicity() {
			t.Fatalf("%s: the rival was not refused on proof: %+v", read, res)
		}
		ws.Store = readable
		if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != 1 {
			t.Fatalf("%s: %d open alerts about a proven fork", read, n)
		}
	}
}

// A list that does not parse is not a shorter list.
func TestACheckWhoseWatcherListsDoNotParseIsNotCompleted(t *testing.T) {
	for _, key := range []string{configStandingWatchers, "l2_signer_aids"} {
		honest, _ := twoHistories(t)
		trusted := newTestWatcherKey(1)
		ws, _ := migratedWatcher(t)
		if err := setStanding(ws, aWatcherHolding(t, &trusted, honest).URL); err != nil {
			t.Fatal(err)
		}
		client := clientTrusting(trusted)
		client.TrustedSigners = ws.trustedL2Signers
		ws.L2 = client
		if err := ws.Store.SetConfig(key, `["cut sho`); err != nil {
			t.Fatal(err)
		}
		if res, err := ws.VerifyKel(context.Background(), presenting(t, honest, SourceOOBI)); err == nil {
			t.Errorf("%s: the check was completed as %+v", key, res)
		}
	}
}

// Whom this agent trusts is read again for each answer. A fault at any of those
// reads leaves the check not completed, whichever answer it struck.
func TestACheckIsNotCompletedWhicheverReadOfTheTrustedWatchersFails(t *testing.T) {
	ws, _ := migratedWatcher(t)
	honest, _ := twoHistories(t)
	trusted := newTestWatcherKey(1)
	if err := setStanding(ws, aWatcherHolding(t, &trusted, honest).URL); err != nil {
		t.Fatal(err)
	}
	// An open alert at an earlier place, which the watcher is asked about too.
	if _, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{AID: honest.AID, SequenceNum: 1, OurDigest: "ours", TheirDigest: "theirs"}); err != nil {
		t.Fatal(err)
	}
	reads, failAt := 0, 0
	client := clientTrusting(trusted)
	client.TrustedSigners = func() ([]string, error) {
		if reads++; reads == failAt {
			return nil, errUnreadable
		}
		return []string{trusted.aid}, nil
	}
	ws.L2 = client
	if res := verifying(t, ws, honest); !res.OK || reads < 3 {
		t.Fatalf("control: the log did not pass with every answer trusted, in %d reads: %+v", reads, res)
	}
	all := reads
	for failAt = 1; failAt <= all; failAt++ {
		reads = 0
		if res, err := ws.VerifyKel(context.Background(), presenting(t, honest, SourceOOBI)); !errors.Is(err, errUnreadable) {
			t.Errorf("read %d of %d: the check was completed as %+v, with error %v", failAt, all, res, err)
		}
	}
}

// A sighting stored without an address is one that reads, not a fault.
func TestASightingWithoutAnAddressIsRead(t *testing.T) {
	ws, db := migratedWatcher(t)
	honest, _ := twoHistories(t)
	verifying(t, ws, honest)
	if _, err := db.Exec(`UPDATE kel_first_seen SET source_url = NULL`); err != nil {
		t.Fatal(err)
	}
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("the log was refused: %+v", res)
	}
	if seen, err := ws.Store.listFirstSeen(honest.AID); err != nil || len(seen) == 0 {
		t.Fatalf("the sightings do not read: %v, %v", seen, err)
	}
}

// takesNoSighting is a store that reads and takes no sighting.
type takesNoSighting struct{ Store }

func (s *takesNoSighting) RecordFirstSeen(FirstSeenRecord) error { return errUnreadable }

// A log whose sighting cannot be kept is not passed either, proven or not.
func TestACheckWhoseSightingCannotBeKeptIsNotCompleted(t *testing.T) {
	honest, _ := twoHistories(t)
	for _, signed := range []bool{true, false} {
		for _, met := range []bool{true, false} {
			in := presenting(t, honest, SourceOOBI)
			if !signed {
				in.Signed, in.NotSigned = nil, "shown without its signatures"
			}
			ws, _ := migratedWatcher(t)
			if met {
				if _, err := ws.VerifyKel(context.Background(), in); err != nil {
					t.Fatal(err)
				}
			}
			ws.Store = &takesNoSighting{Store: ws.Store}
			if res, err := ws.VerifyKel(context.Background(), in); !errors.Is(err, errUnreadable) {
				t.Errorf("signed %v, met before %v: the check was completed as %+v, %v", signed, met, res, err)
			}
		}
	}
}

// The database itself closed, and nothing imitated.
func TestARivalIsNotPassedWithTheDatabaseClosed(t *testing.T) {
	ws, db := migratedWatcher(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	db.Close()
	if res, err := ws.VerifyKel(context.Background(), presenting(t, rival, SourceOOBI)); err == nil {
		t.Fatalf("the check was completed: %+v", res)
	}
}

// A duplicity verdict shown to the owner is not replaced by a later one when
// whether its alert is still open cannot be read.
func TestADuplicityVerdictStaysWhenItsAlertCannotBeRead(t *testing.T) {
	for _, read := range []string{"last check", "alerts"} {
		ws, _ := migratedWatcher(t)
		honest, rival := twoHistories(t)
		verifying(t, ws, honest)
		if err := ws.RecordCheck(verifying(t, ws, rival)); err != nil {
			t.Fatal(err)
		}
		readable := ws.Store
		ws.Store = &unreadable{Store: readable, read: read}
		err := ws.RecordCheck(&VerifyKelResult{OK: true, AID: honest.AID, OverallOutcome: "confirmed"})
		if !errors.Is(err, errUnreadable) {
			t.Errorf("%s: the fault was not told: %v", read, err)
		}
		if c, err := readable.getContactCheck(honest.AID); err != nil || c == nil || c.Verdict != VerdictDuplicity {
			t.Errorf("%s: the check kept is now %+v, %v", read, c, err)
		}
	}
}
