package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/volume"
)

// aBackupKeyFrom is the key an owner whose seed is all b gives an
// organisation, and what opens what is sealed to it.
func aBackupKeyFrom(t *testing.T, aid string, b byte) (*anOwnersBackupKey, []byte) {
	t.Helper()
	priv, pub, err := backup.DeriveSealKeypair(bytes.Repeat([]byte{b}, 64))
	if err != nil {
		t.Fatal(err)
	}
	return &anOwnersBackupKey{OwnerAID: aid, PublicKeyB64: backup.EncodeB64(pub),
		OwnerBytesB64: backup.EncodeB64(bytes.Repeat([]byte{b}, backup.OwnerBytesLen))}, priv
}

// theFoundersBackupKey is what the founding owner's phone gives, and the root
// seed it is made from.
func (o *anOrganisation) theFoundersBackupKey(t *testing.T) (*anOwnersBackupKey, []byte) {
	t.Helper()
	keys, ownerBytes, err := o.owner.ownerBackupSealPublicKeys(o.a.OwnerAID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(o.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return &anOwnersBackupKey{OwnerAID: o.a.OwnerAID, PublicKeyB64: keys[0], OwnerBytesB64: ownerBytes[0]}, root
}

// sealsTo fails unless s seals its backups to exactly these owners' keys and
// knows whose each is.
func sealsTo(t *testing.T, s *CoreServer, want ...*anOwnersBackupKey) {
	t.Helper()
	got, err := s.theOwnersBackupKeys()
	if err != nil {
		t.Fatal(err)
	}
	names := func(k anOwnersBackupKey) string { return k.OwnerAID + " " + k.PublicKeyB64 + " " + k.OwnerBytesB64 }
	var have, wanted []string
	for _, k := range got {
		have = append(have, names(k))
	}
	for _, k := range want {
		wanted = append(wanted, names(*k))
	}
	slices.Sort(have)
	slices.Sort(wanted)
	if !slices.Equal(have, wanted) {
		t.Fatalf("the backups are sealed to\n%s\nwant\n%s", strings.Join(have, "\n"), strings.Join(wanted, "\n"))
	}
}

// aVolumeIsRemade stands in for the machine's encrypted volume, and answers
// whom its recovery slot was last made for.
func aVolumeIsRemade(s *CoreServer) (madeFor func() []string) {
	var mu sync.Mutex
	var last []string
	s.volumeRecovery = func([]string) error { return nil }
	s.volumeRecoveryAgain = func(owners []string) error {
		mu.Lock()
		defer mu.Unlock()
		last = slices.Clone(owners)
		return nil
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

func opensWithTheWordsOf(archive, rootSeed []byte) bool {
	_, _, err := backup.OpenArchive(archive, backup.OpenRequest{BIP39Seed: rootSeed})
	return err == nil
}

// A person is brought into an organisation through both phones' real acts.
// From then on what their recovery words make opens the organisation's
// backups, on its machine and where they are sent, and its volume's recovery
// slot is made for them too; the founding owner's still does. Once they are
// removed, theirs opens nothing made after.
func TestAnOwnerBroughtInOpensTheOrganisationsBackupsUntilTheyAreRemoved(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)
	o := aFoundedOrganisation(t)
	org := o.servedOnItsSite(t)
	madeFor := aVolumeIsRemade(o.m.CoreServer)
	founders, foundersRoot := o.theFoundersBackupKey(t)
	sendsTo(t, o.m.CoreServer)
	sent := func() []byte {
		t.Helper()
		res, err := o.m.backupService().ExportWithReason("", "", "", nil, "daily_timer")
		if err != nil {
			t.Fatal(err)
		}
		return res.Bytes
	}
	o.m.keepTheCopyOnThisDeviceCurrent()
	t.Cleanup(o.m.stopKeepingTheCopyOnThisDevice)
	theCopyIsCurrent := func(what string) []byte {
		t.Helper()
		afterAPass(t, what, func() bool {
			st, err := o.m.backupService().HowTheCopyOnThisDeviceStands()
			return err == nil && !st.IsOwed
		})
		_, archive := theNewestCopyOnTheDevice(t, o.m.CoreServer)
		return archive
	}
	pat := adoptingOwner(t)
	patsRoot, err := storedRootSeed(pat.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if copied := theCopyIsCurrent("the first copy"); !opensWithTheWordsOf(copied, foundersRoot) || opensWithTheWordsOf(copied, patsRoot) {
		t.Fatal("the copy made after the founding is not the founding owner's alone")
	}
	sent()

	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, patTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, org.URL, o.a.MachineAID, founderTok)
	patAID, _ := aPhoneRedeems(t, pat, org.URL, o.a.MachineAID, patTok)["owner_aid"].(string)
	// Given, and not in use until the owners have signed; and no answer the
	// machine gives about the ceremony carries it.
	sealsTo(t, o.m.CoreServer, founders)
	keys, ownerBytes, err := pat.ownerBackupSealPublicKeys(patAID)
	if err != nil {
		t.Fatal(err)
	}
	pats := &anOwnersBackupKey{OwnerAID: patAID, PublicKeyB64: keys[0], OwnerBytesB64: ownerBytes[0]}
	shown, _ := json.Marshal(o.ceremony(t))
	if bytes.Contains(shown, []byte(pats.PublicKeyB64)) || bytes.Contains(shown, []byte(pats.OwnerBytesB64)) {
		t.Fatalf("a ceremony as it is shown carries a backup key: %s", shown)
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := aPhoneSigns(t, pat, org.URL, patTok, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	sealsTo(t, o.m.CoreServer, founders)
	if code, out := aPhoneSigns(t, o.owner, org.URL, founderTok, 1); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature: %d %s", code, out)
	}
	o.founderNext++

	sealsTo(t, o.m.CoreServer, founders, pats)
	copied := theCopyIsCurrent("a copy both owners open")
	archive := sent()
	for who, root := range map[string][]byte{"the founding owner": foundersRoot, "Pat": patsRoot} {
		if !opensWithTheWordsOf(copied, root) {
			t.Errorf("%s does not open the copy on the machine", who)
		}
		if !opensWithTheWordsOf(archive, root) {
			t.Errorf("%s does not open the backup sent away", who)
		}
	}
	bothOwners := []string{volume.OwnerArg(founders.PublicKeyB64, founders.OwnerBytesB64), volume.OwnerArg(pats.PublicKeyB64, pats.OwnerBytesB64)}
	afterAPass(t, "the volume's recovery slot was made for both owners", func() bool { return slices.Equal(madeFor(), bothOwners) })

	// The founding owner's phone gives no key this time: the key recorded for
	// them stays, and the removed owner's goes.
	o.removed(t, patAID)
	sealsTo(t, o.m.CoreServer, founders)
	copied, archive = theCopyIsCurrent("a copy without the removed owner"), sent()
	if !opensWithTheWordsOf(copied, foundersRoot) || !opensWithTheWordsOf(archive, foundersRoot) {
		t.Error("the founding owner does not open what was made after the removal")
	}
	if opensWithTheWordsOf(copied, patsRoot) || opensWithTheWordsOf(archive, patsRoot) {
		t.Error("the removed owner opens what was made after the removal")
	}
	afterAPass(t, "the volume's recovery slot was made for the owner who stays", func() bool { return slices.Equal(madeFor(), bothOwners[:1]) })
}

// An owner carried forward without taking part keeps their key, and the ones
// who take part have theirs.
func TestAnOwnerCarriedForwardKeepsTheirBackupKey(t *testing.T) {
	o := aFoundedOrganisation(t)
	aVolumeIsRemade(o.m.CoreServer)
	founders, _ := o.theFoundersBackupKey(t)
	a, _ := aBackupKeyFrom(t, deviceA, 31)
	c, _ := aBackupKeyFrom(t, deviceC, 32)
	o.gives = map[string]*anOwnersBackupKey{deviceA: a, deviceC: c}
	o.twoOfThreeWithTheFounderCarried(t)
	sealsTo(t, o.m.CoreServer, founders, a, c)
}

// An owner who gives another key at a later ceremony has the later one.
func TestAnOwnerWhoGivesAnotherBackupKeyHasTheLaterOne(t *testing.T) {
	o := aFoundedOrganisation(t)
	aVolumeIsRemade(o.m.CoreServer)
	founders, _ := o.theFoundersBackupKey(t)
	o.aPerson(deviceC, 20)
	first, _ := aBackupKeyFrom(t, deviceC, 32)
	o.gives = map[string]*anOwnersBackupKey{deviceC: first}
	o.bringIn(t, deviceC, 1)
	sealsTo(t, o.m.CoreServer, founders, first)

	later, _ := aBackupKeyFrom(t, deviceC, 33)
	later.OwnerBytesB64 = first.OwnerBytesB64
	o.gives[deviceC] = later
	o.aPerson(deviceA, 30)
	code, c, body := o.start(t, `{"invite":["A"],"threshold":2}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	cTok, aTok := tokenOf(t, c, deviceC), tokenOf(t, c, "A")
	o.personAccepts(t, deviceC, cTok)
	o.personAccepts(t, deviceA, aTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	o.personSigns(t, deviceA, aTok, -1)
	if code, out := o.personSigns(t, deviceC, cTok, 1); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	// A gave none, so A has none, and nobody else goes without for it.
	sealsTo(t, o.m.CoreServer, founders, later)
}

// A machine that stops after the owners' rotation is recorded, and before the
// keys are, records them when it next starts, or before the next ceremony's
// record takes the place of this one's.
func TestAMachineStoppedBeforeItRecordedTheBackupKeysRecordsThemLater(t *testing.T) {
	for name, comesBack := range map[string]func(t *testing.T, o *anOrganisation){
		"at the next start": func(_ *testing.T, o *anOrganisation) { o.m.finishGivingTheBackupsToTheOwners() },
		"at the next ceremony": func(t *testing.T, o *anOrganisation) {
			if code, _, body := o.start(t, `{"remove":["`+deviceC+`"]}`); code != http.StatusOK {
				t.Fatalf("start: %d %s", code, body)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := aFoundedOrganisation(t)
			aVolumeIsRemade(o.m.CoreServer)
			founders, _ := o.theFoundersBackupKey(t)
			o.aPerson(deviceC, 20)
			theirs, _ := aBackupKeyFrom(t, deviceC, 32)
			o.gives = map[string]*anOwnersBackupKey{deviceC: theirs}

			// The keys cannot be recorded: whose they are is a folder.
			whose := filepath.Join(o.m.DataDir, ownersBackupKeysFile)
			before, err := os.ReadFile(whose)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(whose); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(whose, 0o700); err != nil {
				t.Fatal(err)
			}
			// An acceptance reads the file too, so the key is put with the
			// ceremony as it is once accepted.
			delete(o.gives, deviceC)
			o.bringIn(t, deviceC, 1)
			ceremonyMu.Lock()
			c, err := o.m.loadCeremony()
			if err != nil || c.Status != ceremonyApplied || c.backupsFollowed {
				t.Fatalf("the ceremony whose keys could not be recorded: %+v %v", c, err)
			}
			c.backupKeys = []anOwnersBackupKey{*theirs}
			err = o.m.saveCeremony(c)
			ceremonyMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(whose); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(whose, before, 0o600); err != nil {
				t.Fatal(err)
			}
			sealsTo(t, o.m.CoreServer, founders)

			comesBack(t, o)
			sealsTo(t, o.m.CoreServer, founders, theirs)
		})
	}
}

// Once recorded, the keys are not recorded again: what is set after stands.
func TestTheBackupKeysOfACeremonyAreRecordedOnce(t *testing.T) {
	o := aFoundedOrganisation(t)
	aVolumeIsRemade(o.m.CoreServer)
	founders, _ := o.theFoundersBackupKey(t)
	o.aPerson(deviceC, 20)
	theirs, _ := aBackupKeyFrom(t, deviceC, 32)
	o.gives = map[string]*anOwnersBackupKey{deviceC: theirs}
	o.bringIn(t, deviceC, 1)
	if raw, _ := os.ReadFile(o.m.ceremonyPath()); bytes.Contains(raw, []byte(theirs.PublicKeyB64)) {
		t.Error("the ceremony's file still lists the keys")
	}
	if err := o.m.recordAnOwnersBackupKeys(o.a.OwnerAID, []string{founders.PublicKeyB64}, []string{founders.OwnerBytesB64}); err != nil {
		t.Fatal(err)
	}
	o.m.finishGivingTheBackupsToTheOwners()
	sealsTo(t, o.m.CoreServer, founders)
}

// A machine founded before owners were recorded beside their keys knows whose
// its one key is, so the owner who gave it can be removed.
func TestAKeyWithNoOwnerRecordedIsTheFoundingOwners(t *testing.T) {
	o := aFoundedOrganisation(t)
	founders, _ := o.theFoundersBackupKey(t)
	if err := os.Remove(filepath.Join(o.m.DataDir, ownersBackupKeysFile)); err != nil {
		t.Fatal(err)
	}
	sealsTo(t, o.m.CoreServer, founders)
}

// What one owner could do to the others with the key they give is refused
// when they accept, and their invite still stands for a good one.
func TestAnOwnersBackupKeyThatWouldHarmTheOthersIsRefused(t *testing.T) {
	o := aFoundedOrganisation(t)
	aVolumeIsRemade(o.m.CoreServer)
	founders, _ := o.theFoundersBackupKey(t)
	o.aPerson(deviceC, 20)
	good, _ := aBackupKeyFrom(t, deviceC, 32)
	_, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	token := tokenOf(t, c, "C")
	k := o.people[deviceC]
	accept := func(give anOwnersBackupKey) error {
		_, _, err := o.m.recordAcceptance(token, deviceC, k[0].key(), k[1].key(),
			CeremonyExtras{NextPostQuantumDigest: postQuantumOf(t, k[1]), backupKey: &give})
		return err
	}
	for name, give := range map[string]anOwnersBackupKey{
		"another owner's key":         {OwnerAID: deviceC, PublicKeyB64: founders.PublicKeyB64, OwnerBytesB64: good.OwnerBytesB64},
		"another owner's owner bytes": {OwnerAID: deviceC, PublicKeyB64: good.PublicKeyB64, OwnerBytesB64: founders.OwnerBytesB64},
	} {
		if err := accept(give); !errors.Is(err, ErrRedeemMalformed) {
			t.Errorf("%s was answered %v", name, err)
		}
	}
	if got := o.ceremony(t); len(got.backupKeys) != 0 {
		t.Fatalf("a refused key was kept: %+v", got.backupKeys)
	}
	if err := accept(*good); err != nil {
		t.Fatalf("a key of their own was refused after: %v", err)
	}
}

// A ceremony that ends without its rotation leaves the backups as they were
// and keeps none of the keys given for it.
func TestAnAbandonedCeremonyKeepsNoBackupKey(t *testing.T) {
	o := aFoundedOrganisation(t)
	founders, _ := o.theFoundersBackupKey(t)
	o.aPerson(deviceC, 20)
	theirs, _ := aBackupKeyFrom(t, deviceC, 32)
	o.gives = map[string]*anOwnersBackupKey{deviceC: theirs}
	_, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	o.personAccepts(t, deviceC, tokenOf(t, c, "C"))
	ceremonyMu.Lock()
	held, err := o.m.loadCeremony()
	if err != nil || len(held.backupKeys) != 1 {
		t.Fatalf("the key given is not held with the ceremony: %+v %v", held, err)
	}
	held.Status = ceremonyAbandoned
	err = o.m.saveCeremony(held)
	ceremonyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(o.m.ceremonyPath()); bytes.Contains(raw, []byte(theirs.PublicKeyB64)) {
		t.Error("an abandoned ceremony's file still lists a backup key")
	}
	o.m.finishGivingTheBackupsToTheOwners()
	sealsTo(t, o.m.CoreServer, founders)
}

// A machine that takes the place of a lost one with no backup seals to every
// owner who gave a key when they agreed to it, and not to the claimer alone.
func TestAReplacingMachineSealsToEveryOwnerWhoTookPart(t *testing.T) {
	o := aTwoOfThreeOrganisation(t)
	founders, _ := o.theFoundersBackupKey(t)
	c, _ := aBackupKeyFrom(t, deviceC, 32)
	o.gives = map[string]*anOwnersBackupKey{o.a.OwnerAID: founders, deviceC: c}
	w, _ := o.replacedByTwoOfThree(t)
	sealsTo(t, w.m.CoreServer, founders, c)
}

// Whom the volume was made for is the machine's own record: a request cannot
// set it, and a slot is made again for owners it was not made for and once.
func TestWhomTheVolumeIsForIsTheMachinesOwnRecord(t *testing.T) {
	o := aFoundedOrganisation(t)
	s := o.m.CoreServer
	made, added := 0, 0
	fails := true
	s.volumeRecovery = func([]string) error { added++; return nil }
	s.volumeRecoveryAgain = func([]string) error {
		made++
		if fails {
			return os.ErrPermission
		}
		return nil
	}
	s.theOwnersKeepAWayIntoTheVolume()
	if cfg, _ := s.backupService().LoadConfig(); made != 1 || cfg.VolumeSealedTo != "" {
		t.Fatalf("a slot that could not be made is recorded as made (%d tries, %q)", made, cfg.VolumeSealedTo)
	}
	fails = false
	s.theOwnersKeepAWayIntoTheVolume()
	s.theOwnersKeepAWayIntoTheVolume()
	cfg, _ := s.backupService().LoadConfig()
	if made != 2 || added != 1 || cfg.VolumeSealedTo != cfg.WhoItSealsTo() {
		t.Fatalf("made %d and added %d, recorded for %q", made, added, cfg.VolumeSealedTo)
	}

	w := httptest.NewRecorder()
	s.handleBackupPutConfig(w, ownerRequest(http.MethodPut, "/api/backup/config", strings.NewReader(`{"volume_sealed_to":"somebody"}`), s))
	if after, _ := s.backupService().LoadConfig(); after.VolumeSealedTo != cfg.VolumeSealedTo {
		t.Fatalf("a request (%d) set whom the volume is for: %q", w.Code, after.VolumeSealedTo)
	}
}

// AN ORGANISATION'S MACHINE KEEPS A COPY OF ITS OWN BACKUP ON ITSELF.
//
// Nobody sits at it to ask for one: it writes the first after it is founded,
// and another once that is a day old, though nothing only a backup brings
// back changed. Its owner opens each; status says when the newest was made.
func TestAnOwnedMachineKeepsACopyOnItselfAndMakesItAgainEveryDay(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)
	setFor(t, copyIsCheckedEvery, 200*time.Millisecond)
	o := aFoundedOrganisation(t)
	s := o.m.CoreServer
	_, foundersRoot := o.theFoundersBackupKey(t)
	s.keepTheCopyOnThisDeviceCurrent()
	t.Cleanup(s.stopKeepingTheCopyOnThisDevice)
	exports := filepath.Join(s.DataDir, "exports")
	afterAPass(t, "the machine wrote a copy on itself", func() bool { return backup.NewestExportAt(exports) != "" })
	first, archive := theNewestCopyOnTheDevice(t, s)
	if !opensWithTheWordsOf(archive, foundersRoot) {
		t.Fatal("the organisation's owner does not open the copy on its machine")
	}

	time.Sleep(1100 * time.Millisecond) // a copy is named to the second
	if name, _ := theNewestCopyOnTheDevice(t, s); name != first {
		t.Fatalf("a copy made a moment ago was made again: %s, then %s", first, name)
	}
	dayAgo := time.Now().Add(-backup.ACopyIsKeptFor - time.Minute)
	if err := os.Chtimes(filepath.Join(exports, first), dayAgo, dayAgo); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the machine wrote another once the first was a day old", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, s)
		return name != first
	})
	afterAPass(t, "status says when the newest was made", func() bool {
		st := backupStatusAtTheDevice(t, s)
		at, err := time.Parse(time.RFC3339, st.LastCopyOnDeviceAt)
		return err == nil && time.Since(at) < time.Hour && !st.CopyOnDeviceIsBehind
	})
	if _, archive = theNewestCopyOnTheDevice(t, s); !opensWithTheWordsOf(archive, foundersRoot) {
		t.Fatal("the organisation's owner does not open the copy made again")
	}
}
