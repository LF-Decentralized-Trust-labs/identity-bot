package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// Updating the software of an installation restores nothing and reads no
// archive made before the update (ADR-029 Amendment 14, "What an update does
// and does not read"). These are the update paths, each as a device meets it:
//
//   - a person's device, or a machine that keeps its volume, starts the new
//     software over the data it had: it writes a signed copy and asks for a
//     signed complete archive for its destinations, and opens no older one;
//   - a recovery by the words that was waiting when its device was updated is
//     refused at the end of its wait where its archive is not signed, and the
//     start itself is not stopped by it;
//   - a machine whose image changes is restored by its owner's approval from
//     an archive the earlier release wrote, which carried its identity's
//     signature already.

// aPhoneThatBacksUp is a person's device that has founded its identity from
// the test phrase, holds its 24 words and has started again since, so that it
// writes copies as any device in use does. The comparison of the copy on the
// device is put off until the test asks for it.
func aPhoneThatBacksUp(t *testing.T) (*relaytest.Relay, *CoreServer) {
	t.Helper()
	rl := aPhonesWorld(t)
	theCopyIsComparedAfter(t, time.Hour)
	phone := aStartedDevice(t, rl)
	if w := handsOverTheSeed(t, phone, thePhrasesSeed(t)); w.Code != http.StatusCreated {
		t.Fatalf("handover: %d %s", w.Code, w.Body)
	}
	if code, out := commitsAFoundingSignedWith(t, phone, thePhrasesSeed(t)); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	if err := secureenclave.StoreRecoveryPhrase(phone.DataDir, []byte(sealTestMnemonic)); err != nil {
		t.Fatal(err)
	}
	recordsWhereTheSeedCameFromAs(t, phone, secureenclave.SeedFromPhrase)
	return rl, theSameDeviceStartedAgain(t, rl, phone)
}

// anArchiveAnEarlierReleaseOfAPersonsDeviceWrote is an archive the test
// phrase opens that carries no signature of its identity: what a person's
// device wrote before archives were signed.
func anArchiveAnEarlierReleaseOfAPersonsDeviceWrote(t *testing.T) []byte {
	t.Helper()
	return anArchiveBuiltHere(t, backup.ExportRequest{BIP39Seed: thePhrasesSeed(t), Bundle: anEmptyBundle()})
}

// The copy on the device. An earlier release left a copy its identity did not
// sign, with no marker recorded for it or with the marker that release made.
// At its first start the new software finds the copy behind by its marker
// alone and writes a signed one. The older file is never opened: where it is
// not an archive at all, nothing is different.
func TestAnUpdatedDeviceWritesASignedCopyAtItsFirstStartAndOpensNoOlderOne(t *testing.T) {
	for _, c := range []struct {
		name     string
		left     func(t *testing.T) []byte
		recorded string
	}{
		{"a copy its identity did not sign, with no marker recorded", anArchiveAnEarlierReleaseOfAPersonsDeviceWrote, ""},
		{"a copy its identity did not sign, recorded under an earlier marker", anArchiveAnEarlierReleaseOfAPersonsDeviceWrote,
			"a-marker-from-before-copies-were-signed"},
		{"a file that is no archive at all", func(*testing.T) []byte { return []byte("not an archive, and never read as one") },
			"a-marker-from-before-copies-were-signed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rl, phone := aPhoneThatBacksUp(t)
			_, out := theCopyKeptOnTheDevice(t, phone, "kept.iab")
			path := out["path"].(string)
			if backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind {
				t.Fatal("not the case under test: the copy just written is said to be behind")
			}

			// As the earlier release left the device.
			left := c.left(t)
			if err := os.WriteFile(path, left, 0o600); err != nil {
				t.Fatal(err)
			}
			ledger := filepath.Join(filepath.Dir(path), ".what-each-export-holds.json")
			if c.recorded == "" {
				if err := os.Remove(ledger); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			} else {
				raw, _ := json.Marshal(map[string]string{filepath.Base(path): c.recorded})
				if err := os.WriteFile(ledger, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			theCopyIsComparedAfter(t, 50*time.Millisecond)
			again := theSameDeviceStartedAgain(t, rl, phone)
			afterAPass(t, "the updated device wrote a copy without being asked", func() bool {
				name, _ := theNewestCopyOnTheDevice(t, again)
				return name != filepath.Base(path) && !backupStatusAtTheDevice(t, again).CopyOnDeviceIsBehind
			})
			_, newest := theNewestCopyOnTheDevice(t, again)
			signed, err := backup.ReadSigned(newest)
			if err != nil {
				t.Fatalf("the copy written at the first start is not signed by its identity: %v", err)
			}
			if m := signed.Manifest(); m.FormatVersion != backup.FormatVersion || m.WrittenBy != "" || m.AuthTagB64 != "" {
				t.Fatalf("the copy is version %d with a writer's mark %q", m.FormatVersion, m.WrittenBy)
			}
			// The older file was not rewritten in place either.
			if still, err := os.ReadFile(path); err == nil && !bytes.Equal(still, left) {
				t.Fatal("the file the earlier release left was changed")
			}
			again.Stop()

			fresh := aStartedDevice(t, rl)
			asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
			if w := restoreThrough(t, fresh, newest, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("the signed copy does not restore: %d %s", w.Code, w.Body)
			}
		})
	}
}

// The destinations. An earlier release sent each destination a complete
// archive its identity did not sign, and recorded nothing of when archives
// began to be signed. At its first start the new software asks, without
// anybody asking it, for a run that is complete and signed, and records the
// moment. After that a destination is owed nothing more.
func TestAnUpdatedDeviceSendsItsDestinationsASignedCompleteArchiveAtItsFirstStart(t *testing.T) {
	rl, phone := aPhoneThatBacksUp(t)
	dest := sendsTo(t, phone)
	sent := scheduledArchivesIn(t, phone, phone.buildRouter(), func() *http.Request {
		return local("POST", "/api/backup/trigger", "")
	}, dest)
	svc := phone.backupService()
	cfg, err := svc.LoadConfig()
	if err != nil || cfg.ArchivesSignedSince == "" || cfg.Destinations[0].LastFullAt == "" {
		t.Fatalf("a run that sent a signed archive recorded neither when signing began nor the complete archive: %+v %v", cfg, err)
	}
	if svc.OwesItsDestinationsASignedArchive() {
		t.Fatal("a destination that holds a signed complete archive is said to be owed one")
	}

	// As the earlier release left it: what the destination holds is a
	// complete archive its identity did not sign, and nothing says archives
	// were ever signed.
	if len(sent) == 0 {
		t.Fatal("nothing was sent")
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.WriteFile(filepath.Join(dest, e.Name()), anArchiveAnEarlierReleaseOfAPersonsDeviceWrote(t), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.ArchivesSignedSince = ""
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !svc.OwesItsDestinationsASignedArchive() {
		t.Fatal("a destination whose complete archive was made before archives were signed is not said to be owed one")
	}
	phone.Stop()

	// The same device with the new software, started as a device starts.
	again, err := New(Config{DataDir: phone.DataDir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: devicekind.PersonsDevice})
	if err != nil {
		t.Fatal(err)
	}
	again.relayTLS, again.relayClient = rl.TLS(), rl.Client()
	t.Cleanup(again.Stop)
	again.backupService().Scheduler.SetDebounceInterval(10 * time.Millisecond)
	if err := again.Start(); err != nil {
		t.Fatal(err)
	}
	// The archive it sends without being asked: complete, and signed.
	var signed *backup.SignedArchive
	afterAPass(t, "the updated device sent its destination a signed archive without being asked", func() bool {
		for _, raw := range readArchives(t, dest) {
			if s, err := backup.ReadSigned(raw); err == nil {
				signed = s
				return true
			}
		}
		return false
	})
	if m := signed.Manifest(); m.SnapshotType != backup.SnapshotFull || !m.SelfSufficient {
		t.Fatalf("the archive sent at the first start is not complete: %s", m.SnapshotType)
	}
	// The run records what it sent once it has sent it.
	afterAPass(t, "the destination is no longer owed a signed archive, and when signing began is recorded", func() bool {
		after, err := again.backupService().LoadConfig()
		return err == nil && after.ArchivesSignedSince != "" && !again.backupService().OwesItsDestinationsASignedArchive()
	})
}

// A recovery by the words that is waiting when its device is updated. Its
// archive, kept for the wait, was made before archives were signed. The
// updated device starts as any other, and the recovery is refused when it is
// finished, as an archive that is not signed and not as wrong words, with
// nothing written.
func TestARecoveryWaitingWhenItsDeviceIsUpdatedIsRefusedAtItsEndAndStopsNoStart(t *testing.T) {
	rl := aPhonesWorld(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)

	restoring := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, restoring)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, anArchiveAnEarlierReleaseOfAPersonsDeviceWrote(t))

	updated := theSameDeviceStartedAgain(t, rl, restoring)
	updated.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body := activateThroughTheRoute(t, updated, sess.ID, sealTestMnemonic)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveNotSigned {
		t.Fatalf("the waiting recovery answered %d %q, want code %q", code, body, backup.CodeArchiveNotSigned)
	}
	theWordsAreNotBlamed(t, body)
	theStoreIsEmpty(t, updated)
}

// anArchiveAsTheEarlierReleaseWroteIt rewrites a machine's archive in the
// shape the release before this one gave it: format version 1 or 2, the
// writer's name and key in the header, the identity's signature over that
// header, and then the writer's tag over the whole. The machine signs both
// with the keys it holds, as it did then. It is made by this code, so it
// shows a restore takes that shape through the real routes; that this code
// still reads what the earlier release itself wrote is shown by the bytes
// that release made, kept in the backup package's testdata
// (TestAVersionOneHeaderTheEarlierReleaseWroteIsStillRead,
// TestAWholeArchiveTheEarlierReleaseWroteIsStillOpenedAndChecked).
func anArchiveAsTheEarlierReleaseWroteIt(t *testing.T, machine *CoreServer, archive []byte) []byte {
	t.Helper()
	arch, err := backup.DecodeArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := secureenclave.BackupSigningKey(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	m := arch.Manifest
	m.FormatVersion = 1
	for _, slot := range m.KeySlots {
		if slot.OwnerBytesB64 != "" {
			m.FormatVersion = 2
		}
	}
	m.WrittenBy, m.WriterKeyB64 = "machine", backup.EncodeB64(writer.Public().(ed25519.PublicKey))
	m.IdentitySigs = nil
	text, err := backup.ArchiveText(m)
	if err != nil {
		t.Fatal(err)
	}
	signer := backup.LogSigner{Store: machine.DataStore, OwnKey: machine.identitySigningSeed}
	place, err := signer.KeysAt(m.KelSN)
	if err != nil {
		t.Fatal(err)
	}
	if m.IdentitySigs, err = signer.Sign(text, place); err != nil {
		t.Fatal(err)
	}
	header, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	m.AuthTagB64 = backup.EncodeB64(ed25519.Sign(writer, append(header, arch.Ciphertext...)))
	raw, err := backup.EncodeArchive(&backup.ArchiveFile{Manifest: m, Ciphertext: arch.Ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A machine whose image changes is a new machine, and its identity reaches
// it by a restore its owner approves. The archive it is restored from is in
// the shape the release before this one wrote (anArchiveAsTheEarlierReleaseWroteIt):
// version 1 or 2, with a writer's mark, and signed by its identity. The owner's device and the new machine
// take it by that signature, and check nothing of the mark: with the mark's
// tag changed the answer is the same.
func TestAMachineMovedToANewImageIsRestoredFromTheArchiveItsEarlierReleaseWrote(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(m *backup.Manifest)
	}{
		{"as it was written", func(*backup.Manifest) {}},
		{"with the tag of its writer's mark changed", func(m *backup.Manifest) { m.AuthTagB64 = backup.EncodeB64(make([]byte, ed25519.SignatureSize)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			earlier := anArchiveAsTheEarlierReleaseWroteIt(t, w.machine, w.archive)
			arch, err := backup.DecodeArchive(earlier)
			if err != nil {
				t.Fatal(err)
			}
			if arch.Manifest.FormatVersion >= backup.FormatVersion || arch.Manifest.WrittenBy == "" || arch.Manifest.AuthTagB64 == "" {
				t.Fatalf("not the case under test: the archive is not in the earlier release's shape: version %d", arch.Manifest.FormatVersion)
			}
			c.change(&arch.Manifest)
			if w.archive, err = backup.EncodeArchive(&backup.ArchiveFile{Manifest: arch.Manifest, Ciphertext: arch.Ciphertext}); err != nil {
				t.Fatal(err)
			}
			w.told(t, store.ExchangeKindBackupCheck)
			if state, code := w.approveAndSettle(t); state != restoreStatePassed {
				t.Fatalf("an archive the earlier release wrote ended %s (%s)", state, code)
			}
		})
	}
}

// The same move from an archive that carries no signature of its identity is
// refused when the archive is handed over, before any key is used and before
// the owner is asked anything: the machine is as it was, and the older
// machine, whose volume nothing touched, can still be started to make a
// signed one. This is what the release before this one answered too.
func TestAMachineIsNotMovedFromAnArchiveItsIdentityDidNotSign(t *testing.T) {
	w := aCheckOfABackup(t)
	arch, err := backup.DecodeArchive(anArchiveAsTheEarlierReleaseWroteIt(t, w.machine, w.archive))
	if err != nil {
		t.Fatal(err)
	}
	m := arch.Manifest
	m.KelSN, m.KelSAID, m.CiphertextDigestQB64, m.ContentKeyCommitmentB64, m.IdentitySigs = "", "", "", "", nil
	notSigned, err := backup.EncodeArchive(&backup.ArchiveFile{Manifest: m, Ciphertext: arch.Ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	w.told(t, store.ExchangeKindBackupCheck)
	req := httptest.NewRequest("POST", "/api/restore/begin", bytes.NewReader(notSigned))
	req.Header.Set(restoreClaimTokenHeader, "tok-check")
	code, out := callRestore(t, w.fresh.buildRouter(), req)
	if code == http.StatusCreated || out["code"] != "archive_not_eligible" {
		t.Fatalf("an archive its identity did not sign was answered %d %v, want the code archive_not_eligible", code, out)
	}
	theStoreIsEmpty(t, w.fresh)
}
