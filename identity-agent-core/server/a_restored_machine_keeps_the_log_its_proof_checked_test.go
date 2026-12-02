package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sort"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// On a machine, the key log a restore leaves is the one the first record of
// the identity checked: once the merge of the archive's database has recorded
// the identity, the events the archive also carries in its own section are not
// saved over that log. A machine holds its later events to no seed, so an
// event saved there would stand beside the log the proof checked, unchecked
// by it.
func TestARestoredMachineKeepsTheLogItsProofChecked(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	aid := machine.thisIdentityAgentsIdentifier()
	scheduled := aScheduledArchive(t, machine, ownerSeed)

	// The archive as an owner's key opens it, with one more event in its
	// parsed key log than its database holds: an interaction the machine's
	// key in force signs, which verifies. It is written again as the machine
	// writes it.
	bundle, manifest, err := backup.OpenArchive(scheduled, backup.OpenRequest{Mnemonic: sealTestMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	var events []store.EventRecord
	if err := json.Unmarshal(bundle.Sections["kel_events"], &events); err != nil || len(events) != 1 {
		t.Fatalf("the archive's parsed key log is not its founding alone: %d events (%v)", len(events), err)
	}
	founding, err := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	foundingEvent, err := keri.ParseEvent(founding)
	if err != nil {
		t.Fatal(err)
	}
	ixn, err := keri.BuildInteraction(keri.InteractionInput{Prefix: aid, PriorSAID: foundingEvent.SAID, SN: 1,
		Data: []json.RawMessage{json.RawMessage(`{"i":"` + aid + `","s":"0","d":"` + foundingEvent.SAID + `"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := secureenclave.LoadRootSeed(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	keyInForce, err := backup.DerivePairwiseSeed(root, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(keyInForce), ixn), keri.SamePlace(0))
	if err != nil {
		t.Fatal(err)
	}
	unproved := base64.StdEncoding.EncodeToString(ixn)
	events = append(events, store.EventRecord{AID: aid, SequenceNumber: 1, EventType: "ixn", EventJSON: string(ixn),
		RawBytesB64: unproved, CesrSignature: sig, Signatures: []string{sig}, Timestamp: "2026-01-01T00:00:00Z"})
	bundle.Sections["kel_events"], _ = json.Marshal(events)
	bundle.Ordered = bundle.Ordered[:0]
	names := make([]string, 0, len(bundle.Sections))
	for name := range bundle.Sections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: name, Data: bundle.Sections[name]})
	}
	ownerPhraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerSealKey, err := backup.DeriveSealPublicKey(ownerPhraseSeed)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := secureenclave.BackupSigningKey(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	made, err := (&backup.Collector{DataDir: t.TempDir()}).CreateArchive(
		backup.CollectOptions{Tiers: manifest.Tiers},
		backup.ExportRequest{Tiers: manifest.Tiers, Bundle: bundle, SealToPublicKeys: [][]byte{ownerSealKey},
			MachineSigningKey: signingKey, ArchiveSigner: machine.backupService().ArchiveSigner})
	if err != nil {
		t.Fatal(err)
	}

	restored := aFreshMachine(t)
	if w := restoreThrough(t, restored, made.Bytes, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore the machine: %d %s", w.Code, w.Body)
	}
	stored, err := restored.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range stored {
		if ev.RawBytesB64 == unproved {
			t.Fatalf("the archive's parsed interaction at %d, which the database's log does not hold, was "+
				"saved over the log the proof checked", ev.SequenceNumber)
		}
	}
	if len(stored) == 0 {
		t.Fatal("the restored machine holds no key log")
	}
}
