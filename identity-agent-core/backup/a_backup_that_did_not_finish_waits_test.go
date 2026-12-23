package backup

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// aBackupIsLeftUnfinished leaves the record as a run that began a backup of
// kind and never ended it leaves it, and answers the service the next start
// makes.
func aBackupIsLeftUnfinished(t *testing.T, svc *Service, kind string, asked WhoAsked) *Service {
	t.Helper()
	if _, err := svc.begins(kind, asked); err != nil {
		t.Fatalf("the backup was not begun: %v", err)
	}
	return startedAgain(svc)
}

// theWaitIsOver puts the next try of every backup that did not finish in
// the past, as time passing does.
func theWaitIsOver(t *testing.T, svc *Service) {
	t.Helper()
	raw, err := os.ReadFile(svc.underWayPath())
	if err != nil {
		t.Fatal(err)
	}
	var w whatIsUnderWay
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	for _, d := range w.DidNotFinish {
		d.NextTryAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	}
	raw, _ = json.Marshal(w)
	if err := os.WriteFile(svc.underWayPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A copy for an owner's device that did not finish is not begun again at
// once. The next start says it did not finish, refuses whatever asks by
// itself with the time of the next try, gives a person one try, and waits
// longer each time running. One that finishes clears it.
func TestABackupThatDidNotFinishIsNotBegunAgainAtOnce(t *testing.T) {
	svc, _ := anOwnedService(t)
	if len(svc.WhatDidNotFinish()) != 0 {
		t.Fatal("a backup did not finish before any was begun")
	}

	svc = aBackupIsLeftUnfinished(t, svc, KindCopyToCarry, NobodyAsked)
	status, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(status.DidNotFinish) != 1 || status.DidNotFinish[0].Kind != KindCopyToCarry || status.DidNotFinish[0].Times != 1 {
		t.Fatalf("status does not say the copy did not finish: %+v", status.DidNotFinish)
	}
	next, err := time.Parse(time.RFC3339, status.DidNotFinish[0].NextTryAt)
	if wait := time.Until(next); err != nil || wait < 9*time.Minute || wait > 11*time.Minute {
		t.Fatalf("the next try is in %s, want ten minutes: %v", wait, err)
	}

	// Whatever asks by itself is refused, each time, and makes nothing.
	for i := 0; i < 3; i++ {
		_, err = svc.ExportForTheOwnersDevice(NobodyAsked)
		var didNot *ErrABackupDidNotFinish
		if !errors.As(err, &didNot) {
			t.Fatalf("the copy was begun again at once: %v", err)
		}
		if !didNot.NextTryAt.Equal(next) || RefusalCode(err) != CodeABackupDidNotFinish {
			t.Fatalf("the refusal names %s and code %q", didNot.NextTryAt, RefusalCode(err))
		}
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("a refused copy wrote %v", left)
	}
	// It holds back nothing else: the copy kept on this device is made.
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-1.iab", nil); err != nil {
		t.Fatalf("a copy to carry that did not finish held back the copy kept here: %v", err)
	}

	// A person's try is taken, once, and does not finish either.
	if _, err := svc.begins(KindCopyToCarry, APersonAsked); err != nil {
		t.Fatalf("a person was refused their one try: %v", err)
	}
	svc = startedAgain(svc)
	stopped := svc.WhatDidNotFinish()
	if len(stopped) != 1 || stopped[0].Times != 2 {
		t.Fatalf("two running are recorded as %+v", stopped)
	}
	next, _ = time.Parse(time.RFC3339, stopped[0].NextTryAt)
	if wait := time.Until(next); wait < 19*time.Minute || wait > 21*time.Minute {
		t.Fatalf("after two running the next try is in %s, want twenty minutes", wait)
	}

	// Within this wait a person has one try again, and a second is refused.
	ended, err := svc.begins(KindCopyToCarry, APersonAsked)
	if err != nil {
		t.Fatalf("a person was refused their one try: %v", err)
	}
	ended(errors.New("it failed, and the process lived"))
	if _, err := svc.ExportForTheOwnersDevice(APersonAsked); err == nil {
		t.Fatal("a person was given a second try within one wait")
	}

	// When the wait is over it is made without anybody asking, and that it
	// finished clears the record.
	theWaitIsOver(t, svc)
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatalf("the copy was not made once the wait was over: %v", err)
	}
	c.Close()
	if left := svc.WhatDidNotFinish(); len(left) != 0 {
		t.Fatalf("a copy that finished is still recorded as not finishing: %+v", left)
	}
	if status, _ := svc.Status(); len(status.DidNotFinish) != 0 {
		t.Fatal("status still says a backup did not finish")
	}
}

// The wait doubles from ten minutes to a day and no further.
func TestTheWaitAfterNotFinishingGrowsToADay(t *testing.T) {
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute}
	for i, w := range want {
		if got := waitAfterNotFinishing(i + 1); got != w {
			t.Errorf("after %d running the wait is %s, want %s", i+1, got, w)
		}
	}
	for _, times := range []int{9, 30, 5000} {
		if got := waitAfterNotFinishing(times); got != 24*time.Hour {
			t.Errorf("after %d running the wait is %s, want a day", times, got)
		}
	}
}

// The copy kept on this device is owed at every start while it is behind.
// Left unfinished, it is not written again at the next start though it is
// still owed.
func TestACopyKeptHereThatDidNotFinishIsNotWrittenAgainAtTheNextStart(t *testing.T) {
	svc, _ := anOwnedService(t)
	seed := func() (string, error) { return "", nil }
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("first.iab", seed); err != nil || !wrote {
		t.Fatalf("the first copy: wrote %v, %v", wrote, err)
	}
	// What a copy must hold changes, so one is owed, and the process stops
	// while it is made.
	_, another := anotherOwner(t, 21)
	cfg, _ := svc.LoadConfig()
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], another)
	svc = aBackupIsLeftUnfinished(t, svc, KindCopyOnThisDevice, NobodyAsked)

	stands, err := svc.HowTheCopyOnThisDeviceStands()
	if err != nil || !stands.IsOwed {
		t.Fatalf("the copy is not owed after the change: %+v %v", stands, err)
	}
	wrote, err := svc.WriteACopyIfTheOneHereIsBehind("second.iab", seed)
	var didNot *ErrABackupDidNotFinish
	if wrote || !errors.As(err, &didNot) {
		t.Fatalf("the copy that did not finish was written again at the next start: wrote %v, %v", wrote, err)
	}
	if len(keptCopies(t, svc.DataDir)) != 1 {
		t.Fatal("the copy that was kept is gone")
	}
	// A destination's backup is another kind, and is not held back.
	if _, err := svc.begins(KindToDestinations, NobodyAsked); err != nil {
		t.Fatalf("a copy that did not finish held back the destinations' backup: %v", err)
	}
	theWaitIsOver(t, svc)
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("second.iab", seed); err != nil || !wrote {
		t.Fatalf("the copy was not written once the wait was over: wrote %v, %v", wrote, err)
	}
}

// A backup that fails with an error ended: the process lived, and nothing
// waits. And one being made by this process is not taken for one an earlier
// run left.
func TestABackupThatFailedOrIsStillBeingMadeIsNotOneLeftUnfinished(t *testing.T) {
	svc, _ := anOwnedService(t)
	thisMuchIsFree(t, 1<<20)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	if _, err := svc.ExportForTheOwnersDevice(NobodyAsked); err == nil {
		t.Fatal("a copy with no room was made")
	}
	ended, err := svc.begins(KindCopyToCarry, NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	ended(errors.New("the destination was unreachable"))
	if left := svc.WhatDidNotFinish(); len(left) != 0 {
		t.Fatalf("a backup that failed is recorded as one left unfinished: %+v", left)
	}
	// One under way now, read by the same process.
	if _, err := svc.begins(KindToDestinations, NobodyAsked); err != nil {
		t.Fatal(err)
	}
	if left := svc.WhatDidNotFinish(); len(left) != 0 {
		t.Fatalf("a backup this process is making is recorded as not finishing: %+v", left)
	}
}

// A next try dated further ahead than the longest wait was written under a
// clock since put back: it does not hold the backup for longer than a day.
func TestANextTryFarAheadDoesNotHoldABackupBack(t *testing.T) {
	d := DidNotFinish{NextTryAt: time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)}
	now := time.Now()
	if at := d.nextTry(now); at.After(now) {
		t.Fatalf("a next try three days ahead holds the backup until %s", at)
	}
	d.NextTryAt = "soon"
	if at := d.nextTry(now); at.After(now) {
		t.Fatal("a next try that cannot be read holds the backup back")
	}
}
