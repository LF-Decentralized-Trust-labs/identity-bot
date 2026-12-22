package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/keriengine"
	"identity-agent-core/keyderivation"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"
)

// recoveries is the alerts a copy keeps that say the identity's log was
// rotated by somebody else, closed or not.
func (w *witnessedOwnLog) recoveries(t *testing.T, s *CoreServer) []watcher.DuplicityAlert {
	t.Helper()
	all, err := s.WatcherService.DisclosableAlerts(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	var found []watcher.DuplicityAlert
	for _, a := range all {
		if a.Kind == "recovery" {
			found = append(found, a)
		}
	}
	return found
}

// reportedAs is how often a copy reported a finding of one type.
func (w *witnessedOwnLog) reportedAs(s *CoreServer, eventType string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, kind := range w.reported[s] {
		if kind == eventType {
			n++
		}
	}
	return n
}

// rotates has a copy rotate the identity to the key its log committed to,
// committing to next, keeps the rotation as the core keeps its own, and
// returns it as kept. Where next is "" the copy commits to the next key its
// own seed makes.
func (w *witnessedOwnLog) rotates(t *testing.T, s *CoreServer, next string) store.EventRecord {
	t.Helper()
	keys, err := s.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	if next == "" {
		next = keys.Next
	}
	rotated, err := s.KeriDriver.RotateAid(w.aid, keys.Current, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	events, _ := s.DataStore.GetEvents(w.aid)
	last := events[len(events)-1]
	if last.SequenceNumber != rotated.SequenceNumber || len(last.ControllerSignatures()) == 0 {
		t.Fatalf("the rotation was kept as %+v", last)
	}
	return last
}

// witnessTakes has the copy that signed an event send its log, and waits
// until the witness holds that event.
func (w *witnessedOwnLog) witnessTakes(t *testing.T, from *CoreServer, ev store.EventRecord) {
	t.Helper()
	from.witnessOwnLog()
	afterAPass(t, "the witness holds the event the copy sent", func() bool {
		held := w.witnessHolds()
		return len(held) == ev.SequenceNumber+1 && held[ev.SequenceNumber] == digestOfKept(t, ev.RawBytesB64)
	})
}

// witnessHoldsTheInception has the first copy send its log, the inception
// alone, and waits until the witness holds it.
func (w *witnessedOwnLog) witnessHoldsTheInception(t *testing.T) {
	t.Helper()
	w.s.witnessOwnLog()
	afterAPass(t, "the witness holds the inception", func() bool { return len(w.witnessHolds()) == 1 })
}

// witnessIsListed lists the witness at its address where a core looks a
// witness up to read the log it holds, as the registry of witness operators
// lists one.
func (w *witnessedOwnLog) witnessIsListed(t *testing.T) {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	pointTheBootstrapPoolAt(t, w.peer.witnessKey, frontOf(t, w.peer).url)
}

// followsAgainNow makes the first copy's next pass read its witnesses for a
// rotated log at once, as the wait between two reads passing would.
func (w *witnessedOwnLog) followsAgainNow() {
	w.s.witnessing.witnessMu.Lock()
	w.s.witnessing.recoveryFollowedAt = time.Time{}
	w.s.witnessing.witnessMu.Unlock()
}

// keptDigests is the digests of the identity's log as a copy keeps it.
func (w *witnessedOwnLog) keptDigests(t *testing.T, s *CoreServer) []string {
	t.Helper()
	events, err := s.DataStore.GetEvents(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, digestOfKept(t, ev.RawBytesB64))
	}
	return out
}

// saidOfItsIdentity is what a copy answers when asked for its identity.
func saidOfItsIdentity(t *testing.T, s *CoreServer) map[string]interface{} {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handleIdentity(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var said map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &said); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return said
}

// aKeyNobodyHereHolds is a key no seed on any copy in a test makes.
func aKeyNobodyHereHolds(t *testing.T) ([]byte, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	return priv.Seed(), verkeyOf(priv.Seed())
}

// A copy of a device restored from a backup rotates the identity while the
// first copy goes on and signs an interaction at the same place. The rotation
// is signed by the key the log committed to, so by KERI it stands and the
// interaction does not: no duplicity. The first copy, refused by the witness,
// asks what it holds, keeps the finding as an alert of its own kind with both
// events, reports it once, and takes up the log its witnesses hold, with its
// own interaction set aside and not deleted. It signs nothing as the identity
// from then on, though its seed makes the new key too, and goes on following
// the log as the copy that rotated extends it.
func TestARotationARestoredCopyMadeIsRecordedAsARecoveryReportedOnceAndItsLogTakenUp(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	second := w.aSecondCopy(t)

	theirs := w.rotates(t, second, "")
	w.witnessTakes(t, second, theirs)

	mine := w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	if mine.SequenceNumber != theirs.SequenceNumber {
		t.Fatalf("the two copies signed at %d and %d, not at one place", mine.SequenceNumber, theirs.SequenceNumber)
	}
	w.s.witnessOwnLog()
	afterAPass(t, "the recovery is recorded", func() bool { return len(w.recoveries(t, w.s)) == 1 })

	alert := w.recoveries(t, w.s)[0]
	if alert.AID != w.aid || alert.SequenceNum != 1 {
		t.Fatalf("the alert is %+v", alert)
	}
	var evidence watcher.Evidence
	var names struct {
		Witness string `json:"witness"`
	}
	if err := json.Unmarshal([]byte(alert.Evidence), &evidence); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal([]byte(alert.Evidence), &names); names.Witness != w.peer.witnessKey {
		t.Fatalf("the evidence names %q as the witness, not %s", names.Witness, w.peer.witnessKey)
	}
	if err := evidence.Reverify(); err != nil {
		t.Fatalf("the evidence kept does not prove the recovery by itself: %v", err)
	}
	held, _ := base64.StdEncoding.DecodeString(evidence.HeldMessage)
	rival, _ := base64.StdEncoding.DecodeString(evidence.RivalMessage)
	heldEv, err1 := keri.ParseEvent(held)
	rivalEv, err2 := keri.ParseEvent(rival)
	if err1 != nil || err2 != nil || heldEv.SAID != digestOfKept(t, mine.RawBytesB64) || rivalEv.SAID != digestOfKept(t, theirs.RawBytesB64) {
		t.Fatalf("the evidence holds %v and %v, not the interaction and the rotation", heldEv, rivalEv)
	}
	// A recovery is no duplicity: the identity is not marked as forked.
	if got := w.alerts(t, w.s); len(got) != 0 {
		t.Fatalf("a recovery rotation was recorded as duplicity: %+v", got)
	}

	// The log the witness holds is taken up, and the interaction it replaced
	// is set aside, not deleted.
	afterAPass(t, "the rotated log is taken up", func() bool {
		kept := w.keptDigests(t, w.s)
		return len(kept) == 2 && kept[1] == digestOfKept(t, theirs.RawBytesB64)
	})
	aside, err := w.s.DataStore.SupersededEvents(w.aid)
	if err != nil || len(aside) != 1 || digestOfKept(t, aside[0].RawBytesB64) != digestOfKept(t, mine.RawBytesB64) {
		t.Fatalf("the interaction the rotation replaced is set aside as %+v (%v)", aside, err)
	}
	id, _ := w.s.DataStore.GetIdentity()
	theirID, _ := second.DataStore.GetIdentity()
	if id.PublicKey != theirID.PublicKey || id.KeyGeneration != 1 || id.NextKeyDigest != theirID.NextKeyDigest {
		t.Fatalf("the identity's record is at key %s, generation %d, and the copy that rotated at %s, generation %d",
			id.PublicKey, id.KeyGeneration, theirID.PublicKey, theirID.KeyGeneration)
	}

	// Taking the log up does not start this copy signing again: the rotation
	// retired the keys it holds, and that its seed makes the new key too is
	// what a copy left behind looks like. It says so, and stays so.
	stopped := func(s *CoreServer) {
		t.Helper()
		if _, err := s.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
			t.Fatalf("the copy signs as the identity after taking up a log somebody else rotated: %v", err)
		}
		if _, err := s.KeriDriver.Interact(w.aid, []interface{}{map[string]interface{}{"d": "ESignedAfterTheStop"}}); err == nil {
			t.Fatal("the copy signed an event of the log after the stop")
		}
		if said := saidOfItsIdentity(t, s); said["rotated_elsewhere"] != digestOfKept(t, theirs.RawBytesB64) {
			t.Fatalf("the identity is said to be rotated elsewhere by %v, not by the rotation", said["rotated_elsewhere"])
		}
	}
	afterAPass(t, "the taking up is reported", func() bool { return w.reportedAs(w.s, "kel_recovered_log_taken_up") == 1 })
	stopped(w.s)

	// Whoever holds the keys goes on, and this copy follows their log.
	next := w.signs(t, second, "EAnchoredAfterTheRotation")
	w.witnessTakes(t, second, next)
	w.followsAgainNow()
	w.s.witnessOwnLog()
	afterAPass(t, "the first copy follows the log on", func() bool {
		kept := w.keptDigests(t, w.s)
		return len(kept) == 3 && kept[2] == digestOfKept(t, next.RawBytesB64)
	})
	stopped(w.s)

	// It is reported once, the witness was sent nothing of this copy's, and
	// the copy that rotated records and reports nothing.
	if got := w.witnessHolds(); len(got) != 3 {
		t.Fatalf("the witness holds %v", got)
	}
	if n := w.reportedAs(w.s, "kel_recovery_rotation_found"); n != 1 {
		t.Fatalf("the recovery was reported %d times", n)
	}
	if got := w.recoveries(t, w.s); len(got) != 1 {
		t.Fatalf("one recovery is kept as %d alerts", len(got))
	}
	if got, n := w.recoveries(t, second), w.reportedAs(second, "kel_recovery_rotation_found"); len(got) != 0 || n != 0 {
		t.Fatalf("the copy that rotated recorded %d alerts and reported %d", len(got), n)
	}
	if _, err := second.identitySigningSeed(); err != nil {
		t.Fatalf("the copy that rotated no longer signs: %v", err)
	}

	// Closing the alert, or starting again, does not start it signing.
	if err := w.s.WatcherService.ResolveAlert(w.recoveries(t, w.s)[0].ID, "read"); err != nil {
		t.Fatal(err)
	}
	stopped(w.s)
	again := restartedOver(t, w.s)
	again.engineSigns()
	w.wired(t, again)
	stopped(again)

	// What ends the stop is an establishment event made on this device after
	// the one taken up, which a recovery of the identity here makes: the mark
	// names the newest one taken up from the witnesses, and holds while that
	// is the log's newest, or is not in the log at all.
	id, _ = again.DataStore.GetIdentity()
	if id.RotatedElsewhere != digestOfKept(t, theirs.RawBytesB64) {
		t.Fatalf("the identity is marked with %q, not the rotation taken up", id.RotatedElsewhere)
	}
	kept := w.keptDigests(t, again)
	for marked, holds := range map[string]bool{kept[1]: true, "ENotInTheLogKeptHere": true, kept[0]: false, "": false} {
		at := *id
		at.RotatedElsewhere = marked
		if _, got := again.theMarkStillHolds(&at); got != holds {
			t.Fatalf("marked with %q, the stop holds: %v, want %v", marked, got, holds)
		}
	}

	// The person recovers the identity on this device: the recovery rotation
	// a restore makes there. It is signed though the device is stopped, and
	// from it on this copy signs as the identity, sends its log, and is no
	// longer said to be rotated elsewhere.
	recovered, err := again.rotateTheRestoredIdentity(w.aid, recovery.RotateWith{})
	if err != nil {
		t.Fatalf("the identity could not be recovered on the stopped device: %v", err)
	}
	if recovered.SequenceNumber != 3 {
		t.Fatalf("the recovery rotation is at %d", recovered.SequenceNumber)
	}
	if _, err := again.identitySigningSeed(); err != nil {
		t.Fatalf("the device recovered on does not sign as the identity: %v", err)
	}
	if said := saidOfItsIdentity(t, again); said["rotated_elsewhere"] != nil {
		t.Fatalf("the identity is still said to be rotated elsewhere: %v", said["rotated_elsewhere"])
	}
	mineNow, _ := again.DataStore.GetEvents(w.aid)
	w.witnessTakes(t, again, mineNow[3])

	// By KERI that retires the other copy in turn. The next event it signs
	// is refused, and it finds the rotation, records it, and stops.
	w.signs(t, second, "EAnchoredByTheCopyNowRetired")
	second.witnessOwnLog()
	afterAPass(t, "the copy that rotated first records the recovery made here", func() bool { return len(w.recoveries(t, second)) == 1 })
	if _, err := second.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
		t.Fatalf("the copy the recovery retired still signs: %v", err)
	}
}

// On a person's device the stored seed is the person's, and a rotation that
// commits to a key that seed does not make is one this device does not
// follow: somebody else holds what comes next. The recovery is recorded and
// reported, the log is not taken up, and the device signs nothing as the
// identity. Closing the alert, or starting again, does not lift the stop.
func TestOnAPersonsDeviceARotationItsSeedDoesNotMakeIsRecordedNotTakenUpAndNothingIsSigned(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	w.s.kind = devicekind.PersonsDevice
	w.witnessHoldsTheInception(t)
	second := w.aSecondCopy(t)

	_, elsewhere := aKeyNobodyHereHolds(t)
	theirs := w.rotates(t, second, elsewhere)
	w.witnessTakes(t, second, theirs)

	mine := w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	w.s.witnessOwnLog()
	afterAPass(t, "the recovery is recorded", func() bool { return len(w.recoveries(t, w.s)) == 1 })
	afterAPass(t, "the pass that found it has tried to follow it", func() bool {
		w.s.witnessing.witnessMu.Lock()
		defer w.s.witnessing.witnessMu.Unlock()
		return w.s.witnessing.recoveryNotFollowed != ""
	})

	stopped := func(s *CoreServer) {
		t.Helper()
		if _, err := s.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) || !errors.Is(err, errKeyElsewhere) {
			t.Fatalf("the device would still sign as the identity: %v", err)
		}
		if _, err := s.KeriDriver.Interact(w.aid, []interface{}{map[string]interface{}{"d": "ESignedAfterTheStop"}}); err == nil {
			t.Fatal("the device signed an event of the log after the stop")
		}
		if kept := w.keptDigests(t, s); len(kept) != 2 || kept[1] != digestOfKept(t, mine.RawBytesB64) {
			t.Fatalf("the log kept was changed to %v", kept)
		}
		if said := saidOfItsIdentity(t, s); said["rotated_elsewhere"] != digestOfKept(t, theirs.RawBytesB64) {
			t.Fatalf("the identity is said to be rotated elsewhere by %v, not by the rotation", said["rotated_elsewhere"])
		}
	}
	stopped(w.s)
	if n, took := w.reportedAs(w.s, "kel_recovery_rotation_found"), w.reportedAs(w.s, "kel_recovered_log_taken_up"); n != 1 || took != 0 {
		t.Fatalf("the recovery was reported %d times and a taking up %d times", n, took)
	}
	// The witness kept the rotation and took nothing of this device's.
	if got := w.witnessHolds(); len(got) != 2 || got[1] != digestOfKept(t, theirs.RawBytesB64) {
		t.Fatalf("the witness holds %v", got)
	}

	// It is counted apart from the alerts that block a contact.
	counted := func() (float64, float64) {
		t.Helper()
		rec := httptest.NewRecorder()
		w.s.handleWatcherStatus(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		var status map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		recoveries, _ := status["open_recoveries"].(float64)
		alerts, _ := status["open_alerts"].(float64)
		return recoveries, alerts
	}
	if recoveries, alerts := counted(); recoveries != 1 || alerts != 0 {
		t.Fatalf("the status counts %v open recoveries and %v open alerts, want 1 and 0", recoveries, alerts)
	}

	// Reading the alert and closing it does not make the device sign again.
	if err := w.s.WatcherService.ResolveAlert(w.recoveries(t, w.s)[0].ID, "read"); err != nil {
		t.Fatal(err)
	}
	if recoveries, alerts := counted(); recoveries != 0 || alerts != 0 {
		t.Fatalf("with the alert closed the status counts %v open recoveries and %v open alerts", recoveries, alerts)
	}
	stopped(w.s)
	w.s.witnessOwnLog()
	stopped(w.s)
	if n := w.reportedAs(w.s, "kel_recovery_rotation_found"); n != 1 {
		t.Fatalf("a recovery whose alert was closed was reported again: %d times", n)
	}

	// Nor does starting again.
	again := restartedOver(t, w.s)
	again.kind = devicekind.PersonsDevice
	again.engineSigns()
	w.wired(t, again)
	stopped(again)

	// Nor does a record of the finding that can no longer be read: the stop
	// does not depend on a read that fails.
	if _, err := again.DataStore.(*store.SQLiteStore).DB().Exec(`UPDATE duplicity_alerts SET evidence_json = '{' WHERE aid = ?`, w.aid); err != nil {
		t.Fatal(err)
	}
	if _, err := again.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
		t.Fatalf("with the finding unreadable the device signs as the identity: %v", err)
	}
}

// A device that is not a person's takes up whatever log its identity's keys
// signed. Where that log has gone on to a key this device's seed does not
// make, the log is taken up whole and the device signs nothing as the
// identity: its key is on another device now.
func TestALogRotatedOnToAKeyThisDeviceDoesNotHoldIsTakenUpAndNothingIsSigned(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	w.witnessHoldsTheInception(t)
	second := w.aSecondCopy(t)

	theirSeed, elsewhere := aKeyNobodyHereHolds(t)
	first := w.rotates(t, second, elsewhere)
	w.witnessTakes(t, second, first)
	// Whoever holds that key rotates once more, to it.
	second.eventSigners.Store(w.aid, theirSeed)
	_, after := aKeyNobodyHereHolds(t)
	again, err := second.KeriDriver.RotateAid(w.aid, elsewhere, after)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.recordOwnRotation(again); err != nil {
		t.Fatal(err)
	}
	theirLog, _ := second.DataStore.GetEvents(w.aid)
	rotated := theirLog[2]
	w.witnessTakes(t, second, rotated)

	mine := w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	w.s.witnessOwnLog()
	afterAPass(t, "the rotated log is taken up whole", func() bool {
		kept := w.keptDigests(t, w.s)
		return len(kept) == 3 && kept[1] == digestOfKept(t, first.RawBytesB64) && kept[2] == digestOfKept(t, rotated.RawBytesB64)
	})
	afterAPass(t, "the taking up is reported", func() bool { return w.reportedAs(w.s, "kel_recovered_log_taken_up") == 1 })
	if got := w.recoveries(t, w.s); len(got) != 1 || got[0].SequenceNum != 1 {
		t.Fatalf("the recovery is kept as %+v", got)
	}
	aside, _ := w.s.DataStore.SupersededEvents(w.aid)
	if len(aside) != 1 || digestOfKept(t, aside[0].RawBytesB64) != digestOfKept(t, mine.RawBytesB64) {
		t.Fatalf("the interaction the rotation replaced is set aside as %+v", aside)
	}
	if id, _ := w.s.DataStore.GetIdentity(); id.PublicKey != rotated.PublicKey {
		t.Fatalf("the identity's record is at key %s, not the key the log puts in force", id.PublicKey)
	}
	if err := w.s.keyCanSign(); !errors.Is(err, errKeyElsewhere) {
		t.Fatalf("the device would sign as an identity whose key it does not hold: %v", err)
	}
	if _, err := w.s.KeriDriver.Interact(w.aid, []interface{}{map[string]interface{}{"d": "ESignedAfterTheStop"}}); err == nil {
		t.Fatal("the device signed an event of the log with a key it does not hold")
	}
}

// A witness's word records no recovery, and stops nothing. A witness that
// holds only the inception refuses the identity's next event as a place
// taken, and hands over as what it holds there a rotation the key the log
// committed to never signed, one with no signature, one whose signature is
// damaged, a rotation to a key the log did not commit to, or another
// identity's rotation. Nothing is recorded or reported, and the device goes
// on signing. The same rotation signed by the committed key is a recovery:
// recorded once, and the device stops, though this witness alone does not
// make the log it describes the one taken up.
func TestARotationAWitnessHandsOverThatTheCommittedKeyDidNotSignRecordsNothingAndStopsNothing(t *testing.T) {
	notCommitted, notCommittedKey := aKeyNobodyHereHolds(t)
	type had struct {
		theirs    store.EventRecord // the rotation a second copy signed and never sent
		inception store.EventRecord
		aid       string
		witness   string
	}
	for _, c := range []struct {
		name  string
		hands func(t *testing.T, h had) *witness.SignedEvent
	}{
		{"a rotation signed by a key the log never committed to", func(t *testing.T, h had) *witness.SignedEvent {
			raw, _ := base64.StdEncoding.DecodeString(h.theirs.RawBytesB64)
			sig, err := signEventBytes(raw, notCommitted)
			if err != nil {
				t.Fatal(err)
			}
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64, CesrSignature: sig, Signatures: []string{sig}}
		}},
		{"a rotation with a well-formed signature that is not the key's", func(t *testing.T, h had) *witness.SignedEvent {
			was := h.theirs.ControllerSignatures()[0]
			code := was[:2]
			sig, err := keri.MatterRaw(code, was, ed25519.SignatureSize)
			if err != nil {
				t.Fatal(err)
			}
			sig[10] ^= 0xff
			wrong, err := keri.MatterQB64(code, sig)
			if err != nil {
				t.Fatal(err)
			}
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64, CesrSignature: wrong, Signatures: []string{wrong}}
		}},
		{"a rotation with no signature", func(_ *testing.T, h had) *witness.SignedEvent {
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64}
		}},
		{"a rotation to a key the log did not commit to, signed by that key", func(t *testing.T, h had) *witness.SignedEvent {
			after, err := keri.NextDigest(notCommittedKey)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := keri.BuildRotation(keri.RotationInput{
				Prefix: h.aid, Keys: []string{notCommittedKey}, PriorSAID: digestOfKept(t, h.inception.RawBytesB64),
				SN: 1, NextDigests: []string{after}, PriorWitnesses: []string{h.witness},
			})
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signEventBytes(raw, notCommitted)
			if err != nil {
				t.Fatal(err)
			}
			return &witness.SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(raw), CesrSignature: sig, Signatures: []string{sig}}
		}},
		{"another identity's validly signed rotation at that place", func(t *testing.T, _ had) *witness.SignedEvent {
			other := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Rotate()
			return &witness.SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(other.Raws[1]),
				CesrSignature: other.Sigs[1], Signatures: []string{other.Sigs[1]}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			peer := startPeer(t, "witness")
			liar := aWitnessLyingAboutPlace(t, peer, 1)
			w := aWitnessedOwnLogReaching(t, peer, liar.url)
			w.s.witnessOwnLog()
			afterAPass(t, "the witness holds the inception", func() bool { return len(w.witnessHolds()) == 1 })

			second := w.aSecondCopy(t)
			theirs := w.rotates(t, second, "")
			mine := w.signs(t, w.s, "EAnchoredByTheIdentity")
			kept, _ := w.s.DataStore.GetEvents(w.aid)
			liar.handsOver(c.hands(t, had{theirs: theirs, inception: kept[0], aid: w.aid, witness: peer.witnessKey}))

			w.s.witnessOwnLog()
			afterAPass(t, "the witness is found holding another event, and is asked for it", func() bool {
				w.s.witnessing.witnessMu.Lock()
				defer w.s.witnessing.witnessMu.Unlock()
				return len(w.s.witnessing.judgedOtherwise) == 1 && liar.wasAsked() > 0
			})
			nothingCameOfIt := func(when string) {
				t.Helper()
				all, err := w.s.WatcherService.DisclosableAlerts(w.aid)
				if err != nil || len(all) != 0 {
					t.Fatalf("%s, alerts were recorded on a witness's word: %+v (%v)", when, all, err)
				}
				w.mu.Lock()
				reported := append([]string(nil), w.reported[w.s]...)
				w.mu.Unlock()
				if len(reported) != 0 {
					t.Fatalf("%s, findings were reported on a witness's word: %v", when, reported)
				}
				if _, err := w.s.identitySigningSeed(); err != nil {
					t.Fatalf("%s, the device no longer signs as the identity: %v", when, err)
				}
				if kept := w.keptDigests(t, w.s); len(kept) != 2 || kept[1] != digestOfKept(t, mine.RawBytesB64) {
					t.Fatalf("%s, the log kept was changed to %v", when, kept)
				}
				if said := saidOfItsIdentity(t, w.s); said["rotated_elsewhere"] != nil {
					t.Fatalf("%s, the identity is said to be rotated elsewhere: %v", when, said["rotated_elsewhere"])
				}
			}
			nothingCameOfIt("asked once")
			w.judgedAfresh(t, liar)
			nothingCameOfIt("asked again")

			// The same rotation with the committed key's signature is a
			// recovery. This witness shows it, so the device stops; the log is
			// not taken up, because the witnesses, read as a restore reads
			// them, do not hold it.
			liar.handsOver(&witness.SignedEvent{RawBytesB64: theirs.RawBytesB64, CesrSignature: theirs.ControllerSignatures()[0],
				Signatures: theirs.ControllerSignatures()})
			w.judgedAfresh(t, liar)
			afterAPass(t, "the recovery is recorded", func() bool { return len(w.recoveries(t, w.s)) == 1 })
			if _, err := w.s.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
				t.Fatalf("the device still signs as an identity a witness showed rotated: %v", err)
			}
			if kept := w.keptDigests(t, w.s); len(kept) != 2 || kept[1] != digestOfKept(t, mine.RawBytesB64) {
				t.Fatalf("a log one witness described was taken up: %v", kept)
			}
			// Nor is the log sent again while the device is stopped: the
			// passes that follow, one of which asks the witness afresh after
			// it would have sent, send the witness nothing for that place.
			liar.mu.Lock()
			sent := liar.refused
			liar.mu.Unlock()
			w.judgedAfresh(t, liar)
			w.judgedAfresh(t, liar)
			liar.mu.Lock()
			sentNow := liar.refused
			liar.mu.Unlock()
			if sentNow != sent {
				t.Fatalf("the stopped device sent its log %d more times", sentNow-sent)
			}
			if got, n := w.recoveries(t, w.s), w.reportedAs(w.s, "kel_recovery_rotation_found"); len(got) != 1 || n != 1 {
				t.Fatalf("one recovery is kept as %d alerts and was reported %d times", len(got), n)
			}
			if got := w.alerts(t, w.s); len(got) != 0 {
				t.Fatalf("duplicity was recorded beside the recovery: %+v", got)
			}
		})
	}
}

// An owner identity's log that a witness holds a recovery rotation of, where
// this device keeps an anchor it signed, was rotated by somebody who holds
// the owner identity's next key. That is no duplicity, so the owner identity
// is not marked as forked. It is recorded as a recovery, and this device does
// not extend that log again, also while its witness cannot be asked.
func TestAnOwnerLogAWitnessHoldsARecoveryRotationOfIsRecordedSoAndNotExtended(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	ws := watcher.NewService(watcher.NewSQLiteStore(s.DataStore.(*store.SQLiteStore).DB()))
	reported := 0
	ws.OnEvent = func(eventType string, _ map[string]interface{}) {
		if eventType == "kel_recovery_rotation_found" {
			reported++
		}
	}
	s.WatcherService = ws
	w.holdsTheFounding(t, s, owner)
	w.goesDown()
	mine, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil || mine.SN != 1 {
		t.Fatalf("the anchor: %+v, %v", mine, err)
	}

	// The rotation, as whoever holds the owner identity's next key signs it.
	id, _, err := s.DataStore.MachineOwnerIdentity(owner)
	if err != nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := keyderivation.Ed25519Key(root, keyderivation.MachineOwner, 0, id.KeyBytes, 1)
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := s.DataStore.GetEvents(owner)
	after, _ := keri.NextDigest(verkeyOf(make([]byte, 32)))
	raw, err := keri.BuildRotation(keri.RotationInput{
		Prefix: owner, Keys: []string{verkeyOf(next.Seed())}, PriorSAID: digestOfKept(t, kept[0].RawBytesB64),
		SN: 1, NextDigests: []string{after}, PriorWitnesses: []string{w.peer.witnessKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signEventBytes(raw, next.Seed())
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	s.WitnessService.FetchEvent = func(context.Context, string) (witness.SignedEvent, error) {
		return witness.SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(raw), CesrSignature: sig, Signatures: []string{sig}}, nil
	}
	designated, _, err := s.ownerLogWitnessing(owner)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		err = s.ownerLogHeldOtherwise(owner, designated, 1, "a witness holds it otherwise")
		if !errors.Is(err, errOwnerLogHeldOtherwise) || errors.Is(err, store.ErrOwnerIdentityDuplicitous) || !strings.Contains(err.Error(), rotation.SAID) {
			t.Fatalf("refused with %v", err)
		}
	}
	if got, _, _ := s.DataStore.MachineOwnerIdentity(owner); got.DuplicitousAt != nil {
		t.Fatalf("a recovery rotation marked the owner identity duplicitous at %d", *got.DuplicitousAt)
	}
	all, err := ws.DisclosableAlerts(owner)
	if err != nil || len(all) != 1 || all[0].Kind != "recovery" || all[0].SequenceNum != 1 || reported != 1 {
		t.Fatalf("the recovery is kept as %+v (%v), reported %d times", all, err, reported)
	}

	// The witness is still down, so nothing can be asked: the log is not
	// extended all the same, and nothing more is reserved.
	reservedBefore, _ := s.DataStore.OwnerLogReservations(owner)
	if _, err := s.anchorInOwnerLog(owner, aMachine, 1, aMachinesRotation); !errors.Is(err, errOwnerLogHeldOtherwise) {
		t.Fatalf("the device extended an owner identity's log that somebody else rotated: %v", err)
	}
	if res, _ := s.DataStore.OwnerLogReservations(owner); len(res) != len(reservedBefore) {
		t.Fatalf("%d places are reserved, and %d were", len(res), len(reservedBefore))
	}
	if log := keptOwnerLog(t, s, owner); len(log) != 2 {
		t.Fatalf("the kept log has %d events", len(log))
	}

	// The anchor this device signed is still waiting to be sent. With the
	// witness up again, the next pass ends that job and sends nothing: the
	// witness is not shown the event the rotation replaced.
	w.askedWhileDown(t, 2)
	w.down.Store(false)
	dueNow(t, s, owner)
	s.witnessOwnLog()
	afterAPass(t, "the job of the log rotated elsewhere ends", func() bool { return !hasOwnerLogJob(s) })
	if held := w.holds(t, owner); len(held) != 1 {
		t.Fatalf("the witness was sent %d events of a log somebody else rotated", len(held)-1)
	}
}

// An organisation's machine signs with a key its owners name, and its owners
// rotate the organisation's log. A rotation of theirs that replaces an
// interaction the machine signed stops the machine like any other while its
// kept log does not hold it. What comes next is the owners' to say, by that
// rotation: where it names a key this machine makes, the machine takes the
// log up and signs on, unmarked; where it names another machine, this one
// stops as its own rule says and takes nothing up.
func TestAnOrganisationsMachineFollowsItsOwnersRotationThatReplacesWhatItSigned(t *testing.T) {
	for _, c := range []struct {
		name       string
		namesItKey bool
	}{
		{"a rotation that names this machine's next key", true},
		{"a rotation that names another machine", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := aFoundedOrganisation(t)
			m := o.m.CoreServer
			// The machine's own background work ends first: what follows
			// drives each step by hand.
			if !m.endBackground(backgroundStopWait) {
				t.Fatal("the machine's background work did not end")
			}
			id, _ := m.DataStore.GetIdentity()
			ws := watcher.NewService(watcher.NewSQLiteStore(m.DataStore.(*store.SQLiteStore).DB()))
			var reported []string
			ws.OnEvent = func(eventType string, _ map[string]interface{}) { reported = append(reported, eventType) }
			m.WatcherService = ws

			// The owners' rotation, after the newest event of the log.
			root, _ := storedRootSeed(m.DataDir)
			next, _ := ownKeyPathOf(id).SigningSeed(root, 1)
			clear(root)
			named := ed25519.NewKeyFromSeed(next)
			if !c.namesItKey {
				named = ed25519.NewKeyFromSeed([]byte("another machine's seed, 32 bytes"))
			}
			rotation := o.theOwnersRotationNaming(t, verkeyOf(named.Seed()), named, true)
			theWitnessesAreAsked(t, m, func(string, []store.EventRecord) ([]map[string]interface{}, error) {
				return []map[string]interface{}{rotation}, nil
			})
			rotationRaw, _ := base64.StdEncoding.DecodeString(rotation["raw_bytes_b64"].(string))
			rotationSAID := digestOfKept(t, rotation["raw_bytes_b64"].(string))

			// The machine signs an interaction at the place the rotation takes.
			before, _ := m.DataStore.GetEvents(id.AID)
			mineRaw, mineSig := interacts(t, m, "EAnchoredByTheMachine")
			var prior [][]byte
			for _, ev := range before {
				raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
				message, err := drivers.SignedMessageAsSent(raw, ev.ControllerSignatures())
				if err != nil {
					t.Fatal(err)
				}
				prior = append(prior, message)
			}
			kept, err1 := drivers.SignedMessageAsSent(mineRaw, []string{mineSig})
			rival, err2 := drivers.SignedMessageAsSent(rotationRaw, rotation["cesr_signatures"].([]string))
			if err1 != nil || err2 != nil {
				t.Fatal(err1, err2)
			}

			// A witness shows the rotation: it is a recovery, and the machine
			// stops until its log holds it.
			if !m.aWitnessHoldsARecovery(id.AID, &witnessedFork{place: len(before), prior: prior, kept: kept, rival: rival,
				witness: "BAWitnessOfTheOrganisation", replaces: true}) {
				t.Fatal("the owners' rotation was not recorded as a recovery")
			}
			if _, err := m.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
				t.Fatalf("the machine signs on a branch its owners' rotation replaced: %v", err)
			}

			m.followARecoveryThatStands()
			now, _ := m.DataStore.GetIdentity()
			log, _ := m.DataStore.GetEvents(id.AID)
			if now.RotatedElsewhere != "" {
				t.Fatalf("an organisation's machine was marked as rotated elsewhere: %q", now.RotatedElsewhere)
			}
			if c.namesItKey {
				if len(log) != len(before)+1 || digestOfKept(t, log[len(before)].RawBytesB64) != rotationSAID {
					t.Fatalf("the owners' rotation was not taken up: %d events", len(log))
				}
				aside, _ := m.DataStore.SupersededEvents(id.AID)
				if len(aside) != 1 {
					t.Fatalf("%d events were set aside, want the machine's interaction", len(aside))
				}
				seed, err := m.identitySigningSeed()
				if err != nil || verkeyOf(seed) != verkeyOf(named.Seed()) {
					t.Fatalf("the machine does not sign on with the key its owners named: %v", err)
				}
				if now.NoLongerListed != "" {
					t.Fatalf("the machine was marked as no longer listed: %q", now.NoLongerListed)
				}
				return
			}
			if now.NoLongerListed != rotationSAID {
				t.Fatalf("the machine is marked no longer listed by %q, not by the owners' rotation", now.NoLongerListed)
			}
			if _, err := m.identitySigningSeed(); !errors.Is(err, errKeyElsewhere) {
				t.Fatalf("the machine its owners replaced still signs: %v", err)
			}
			if len(log) != len(before)+1 || digestOfKept(t, log[len(before)].RawBytesB64) == rotationSAID {
				t.Fatalf("a machine its owners replaced took their log up: %d events", len(log))
			}
		})
	}
}

// anEngineThatFailsACommit is the KERI engine of a core, failing the commit a
// test names: the store too busy, or the process ending, between two events
// of a log being taken up.
type anEngineThatFailsACommit struct {
	*keriengine.Engine
	commits atomic.Int32
	failAt  int32
	failed  atomic.Int32
}

func (e *anEngineThatFailsACommit) Commit(name string, raw []byte, sigs []string, keep func(drivers.KELKeep) error) (*keriengine.CommitResult, error) {
	if e.commits.Add(1) == e.failAt {
		e.failed.Add(1)
		return nil, errors.New("the store is busy")
	}
	return e.Engine.Commit(name, raw, sigs, keep)
}

// A take-up that stops partway leaves the device stopped. The witnesses hold
// the other copy's rotation and an interaction it signed after it. The
// rotation is added here, and the next event fails. The kept log then holds
// the rotation, so no recovery stands over it any more, and what keeps the
// device from signing an event of its own at the place of the other copy's
// interaction is the mark, written before the first event was added. It holds
// after a restart too, and a later pass finishes the take-up.
func TestATakeUpThatStopsPartwayLeavesTheDeviceStopped(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	engine := &anEngineThatFailsACommit{Engine: w.s.KeriDriver.(*keriengine.Engine), failAt: 2}
	w.s.KeriDriver = engine
	w.witnessHoldsTheInception(t)
	second := w.aSecondCopy(t)

	theirs := w.rotates(t, second, "")
	w.witnessTakes(t, second, theirs)
	after := w.signs(t, second, "EAnchoredAfterTheRotation")
	w.witnessTakes(t, second, after)

	w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	w.s.witnessOwnLog()
	afterAPass(t, "the take-up fails at its second event", func() bool { return engine.failed.Load() == 1 })
	afterAPass(t, "the pass that failed has said why", func() bool {
		w.s.witnessing.witnessMu.Lock()
		defer w.s.witnessing.witnessMu.Unlock()
		return w.s.witnessing.recoveryNotFollowed != ""
	})

	partway := func(s *CoreServer) {
		t.Helper()
		kept := w.keptDigests(t, s)
		if len(kept) != 2 || kept[1] != digestOfKept(t, theirs.RawBytesB64) {
			t.Fatalf("the kept log is %v, not the rotation alone", kept)
		}
		if _, stands := s.aRecoveryStandsOver(w.aid); stands {
			t.Fatal("the recovery still stands over a log that holds its rotation")
		}
		if id, _ := s.DataStore.GetIdentity(); id.RotatedElsewhere != digestOfKept(t, theirs.RawBytesB64) {
			t.Fatalf("the identity is marked with %q, not the rotation", id.RotatedElsewhere)
		}
		if _, err := s.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
			t.Fatalf("a device whose take-up stopped partway signs as the identity: %v", err)
		}
	}
	partway(w.s)

	again := restartedOver(t, w.s)
	again.engineSigns()
	w.wired(t, again)
	partway(again)

	// The next pass goes on with it.
	again.witnessOwnLog()
	afterAPass(t, "a later pass finishes the take-up", func() bool {
		kept := w.keptDigests(t, again)
		return len(kept) == 3 && kept[2] == digestOfKept(t, after.RawBytesB64)
	})
	if _, err := again.identitySigningSeed(); !errors.Is(err, errRotatedElsewhere) {
		t.Fatalf("the device signs as the identity once the take-up is finished: %v", err)
	}
}
