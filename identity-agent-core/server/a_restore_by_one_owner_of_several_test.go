package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"

	keri "github.com/grapeid/keri-go"
)

// An organisation with several owners is restored by one of them where that
// owner meets the owners' threshold alone: the recovery rotation lists the
// machine's new key, the restoring owner's revealed key and new pair, and
// every other owner carried forward exactly as the log lists them. Where the
// threshold needs more than one owner, the owner does not restore alone: the
// owners' ceremony makes the rotation.
func TestOneOwnerOfSeveralRestoresAloneOnlyWhereTheyMeetTheThreshold(t *testing.T) {
	for _, tc := range []struct {
		threshold int
		alone     bool
	}{{1, true}, {2, false}} {
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, tc.threshold)
		records := o.m.kelToPresent(o.a.MachineAID)
		events, kel, newest, err := theLogOf(records)
		if err != nil {
			t.Fatal(err)
		}
		root, err := storedRootSeed(o.owner.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		// The founding owner's approval is taken either way: alone at 1 of
		// 2, and as the opening of the owners' ceremony at 2 of 2
		// (TestATwoOfThreeOrganisationIsRestoredByTwoOwnersApprovals).
		if approval := whatTheOwnersOfARestoreRefuse(records, "", o.a.OwnerAID); approval != nil {
			t.Fatalf("%d of 2: the founding owner's approval was refused: %+v", tc.threshold, approval)
		}
		if !tc.alone {
			if _, err := anOwnerWhoRestoresAlone(newest, theOwnersShapeOf(t, kel), o.a.OwnerAID); err == nil {
				t.Errorf("2 of 2: the founding owner is taken to meet the threshold alone")
			}
			continue
		}

		// The recovery rotation as the machine builds it from the keys the
		// founding owner's approval names.
		r := o.aRestoresRotation(t)
		if r.ks.Threshold != 1 || !r.ks.Owners[1].Carried || r.ks.Owners[1].Key != r.owners[1].Key {
			t.Fatalf("C is not carried forward as the log lists them at 1 of 2: %+v", r.ks)
		}
		raw := r.raw
		// The founding owner's device signs it, at its own place.
		key, at, err := theOwnersKeyForTheRotation(raw, root, o.a.MachineAID, o.a.OwnerAID, events, kel, newest)
		if err != nil {
			t.Fatalf("the founding owner's device would not sign the recovery rotation: %v", err)
		}
		zero(key)
		if at.Index != 1 || at.Ondex != 0 || at.CurrentOnly {
			t.Fatalf("the founding owner signs at %+v, want key 1 opening digest 0", at)
		}
		// Asked as C, carried forward and taking no part, it is not signed.
		if _, _, err := theOwnersKeyForTheRotation(raw, root, o.a.MachineAID, deviceC, events, kel, newest); err == nil {
			t.Fatal("the rotation was signed as C, who is carried forward")
		}
	}
}

// aRestore is a recovery rotation of an organisation as the machine being
// restored builds it from the keys the founding owner's approval names, the
// other owners carried.
type aRestore struct {
	raw        []byte
	ks         theOwnersKeyState
	owners     []drivers.NamedOwner
	newMachine ed25519.PrivateKey
}

func (o *anOrganisation) aRestoresRotation(t *testing.T) aRestore {
	t.Helper()
	events, kel, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
	if err != nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(o.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	owners, _ := ownersWhoNameTheMachinesKey(kel)
	part, who := theApprovingOwnersPart(t, root, owners, newest.NextDigest, events, o.a.OwnerAID)
	newMachine := ed25519.NewKeyFromSeed(seedOf(99))
	ks, err := theRecoveryRotationsKeyState(newest, owners, who, part, iacrypto.VerkeyQB64(newMachine.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		t.Fatal(err)
	}
	tip := events[len(events)-1]
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: o.a.MachineAID, Keys: keys, PriorSAID: tip.SAID,
		SN: int(tip.SN) + 1, NextDigests: next, Isith: kt, Nsith: nt, PriorWitnesses: events[0].Witnesses,
		Toad: func() *int { n := 1; return &n }(), Data: anchors})
	if err != nil {
		t.Fatal(err)
	}
	return aRestore{raw: raw, ks: ks, owners: owners, newMachine: newMachine}
}

// theApprovingOwnersPart is the part of a recovery rotation the owner aid's
// approval names, made on the owner's own device from its root seed: the key
// the log committed to, its place, and the owner's next pair.
func theApprovingOwnersPart(t *testing.T, root []byte, owners []drivers.NamedOwner, priorNext []string,
	events []*keri.Event, aid string) (*theRecoveryRotationsOwnerKeys, int) {
	t.Helper()
	for who, owner := range owners {
		if owner.AID != aid {
			continue
		}
		g, err := ownerGenerationIn(root, owner.AID, events)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ownerKeyAt(root, owner.AID, g)
		if err != nil {
			t.Fatal(err)
		}
		defer zero(key)
		pub := iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))
		ondex, ok := placeOfItsDigest(pub, priorNext)
		if !ok {
			t.Fatalf("%s's key at generation %d is not one the log committed to", aid, g)
		}
		next, err := ownerCommitmentAt(root, owner.AID, g+1)
		if err != nil {
			t.Fatal(err)
		}
		return &theRecoveryRotationsOwnerKeys{Key: pub, Ondex: ondex, Next: []string{next.Classical, next.PostQuantum}}, who
	}
	t.Fatalf("%s is not an owner the log names", aid)
	return nil, -1
}

// An owner's recovery words restore that owner's own identity and are never
// taken by a machine: a machine asked to restore an organisation by them
// refuses (the_owners_approve_this_restore), and keeps neither the seed the
// words make nor any owner key they make: none of them is anywhere in its
// data directory afterwards, in any form a store writes bytes in.
func TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	was, _ := machine.DataStore.GetIdentity()
	archive := aScheduledArchive(t, machine, ownerSeed)
	restored := aFreshMachine(t)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), recovery.CodeTheOwnersApproveThisRestore) {
		t.Fatalf("a machine took an owner's words: %d %s", w.Code, w.Body)
	}
	if id, _ := restored.DataStore.GetIdentity(); id != nil {
		t.Fatalf("the refused restore left an identity: %+v", id)
	}
	// Start and activate refuse the words as verify does.
	for _, path := range []string{"/api/recovery/start", "/api/recovery/sessions/any-session/activate"} {
		body, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
		w := httptest.NewRecorder()
		restored.buildRouter().ServeHTTP(w, local("POST", path, string(body)))
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != recovery.CodeTheOwnersApproveThisRestore {
			t.Fatalf("%s took an owner's words on a machine: %d %s", path, w.Code, w.Body)
		}
	}
	owners, _ := machine.ownersOfOwnIdentity(was.AID)
	words, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	secrets := map[string][]byte{"the seed the words make": words}
	for g := uint32(1); g <= 2; g++ {
		k, err := ownerKeyAt(words, owners[0], g)
		if err != nil {
			t.Fatal(err)
		}
		secrets[fmt.Sprintf("the owner's key at generation %d", g)] = k.Seed()
	}
	forms := func(b []byte) [][]byte {
		return [][]byte{b, []byte(base64.StdEncoding.EncodeToString(b)), []byte(base64.RawURLEncoding.EncodeToString(b)),
			[]byte(base64.URLEncoding.EncodeToString(b)), []byte(hex.EncodeToString(b))}
	}
	files := 0
	err := filepath.WalkDir(restored.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files++
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for what, secret := range secrets {
			for _, form := range forms(secret) {
				if bytes.Contains(body, form) {
					t.Errorf("%s is kept in %s", what, path)
				}
			}
		}
		return nil
	})
	if err != nil || files == 0 {
		t.Fatalf("the restored machine's data directory could not be read (%d files): %v", files, err)
	}
}

// theOwnersShapeOf is the owners kel names, the machine's key first.
func theOwnersShapeOf(t *testing.T, kel []map[string]interface{}) []drivers.NamedOwner {
	t.Helper()
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		t.Fatal("the log is not in the owners' shape")
	}
	return owners
}
