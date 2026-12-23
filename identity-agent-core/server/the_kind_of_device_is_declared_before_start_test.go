package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// The kind of device a core runs on is declared before it starts, and decides
// which of the three acts may put a root seed there (ADR-029 Amendment 10,
// decisions 1 and 2).

// aCoreOver is a core made by New over dir, told kind, or the error New
// answered.
func aCoreOver(t *testing.T, dir string, kind devicekind.Kind) (*CoreServer, error) {
	t.Helper()
	s, err := New(Config{DataDir: dir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: kind})
	if err == nil {
		t.Cleanup(s.Stop)
	}
	return s, err
}

func theKindRefusal(t *testing.T, err error) *ErrDeviceKind {
	t.Helper()
	var refused *ErrDeviceKind
	if !errors.As(err, &refused) {
		t.Fatalf("not a refusal to serve over the kind of device: %v", err)
	}
	return refused
}

// aDirectoryHoldingAnIdentity is a data directory whose store holds an
// identity, and no root seed.
func aDirectoryHoldingAnIdentity(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAFixtureIdentity(st, store.IdentityState{AID: "EAnIdentityHeldBeforeThisStart00000000000000", PublicKey: "DKey"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

// aDirectoryHoldingASeed is a data directory that holds a root seed and no
// identity.
func aDirectoryHoldingASeed(t *testing.T) string {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	if _, err := seedwraptest.AStartedMachinesSeed(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A core told nothing that holds nothing is a front end only: the kind that
// makes nothing. Started with a relay named, it makes no seed and enrols
// nowhere, takes no person's seed, founds nothing and offers nothing.
func TestACoreToldNoKindThatHoldsNothingIsAFrontEndOnly(t *testing.T) {
	rl := aPhonesWorld(t)
	s := aStartedCore(t, rl, devicekind.Undeclared)
	if s.DeviceKind() != devicekind.FrontEndOnly {
		t.Fatalf("a core told nothing is %q", s.DeviceKind())
	}
	s.waitUntilTheRelayWaits(t)
	nothingWasMadeOn(t, s)

	if w := handsOver(t, s); w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
		t.Fatalf("a front end took a person's root seed: %d %s", w.Code, w.Body)
	}
	if code, out := commitsAFoundingSignedWith(t, s, thePhrasesSeed(t)); code == http.StatusCreated {
		t.Fatalf("a front end founded an identity: %v", out)
	}
	rt := s.buildRouter()
	// Nor the words that make the seed: in force, or being moved to.
	for _, held := range []string{"", "/moving-to"} {
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, local("PUT", "/api/keystore/recovery-phrase"+held, `{"phrase":"`+sealTestMnemonic+`"}`))
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
			t.Fatalf("a front end was handed recovery words%s: %d %s", held, w.Code, w.Body)
		}
	}
	// Nor the messaging seed the words make.
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, local("POST", "/api/keystore/messaging-seed", `{"seed_hex":"`+strings.Repeat("07", 32)+`"}`))
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
		t.Fatalf("a front end was handed a messaging seed: %d %s", w.Code, w.Body)
	}
	// Nor the words for a restore, refused before they are tried: what is sent
	// is no archive, and the answer is about the device.
	for _, step := range []string{"verify", "start"} {
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, local("POST", "/api/recovery/"+step, `{"archive_b64":"bm90IGFuIGFyY2hpdmU=","mnemonic":"`+sealTestMnemonic+`"}`))
		if codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
			t.Fatalf("a front end was handed words to %s a restore: %d %s", step, w.Code, w.Body)
		}
	}
	// Nor the words, or the seed they make, to seal a backup with.
	takesNoWordsToSealABackupWith(t, s)
	if _, err := secureenclave.LoadRecoveryPhrase(s.DataDir); !errors.Is(err, secureenclave.ErrNoRecoveryPhrase) {
		t.Fatalf("a front end holds recovery words: %v", err)
	}
	for _, offer := range [][2]string{{"POST", "/api/pairing/begin"}, {"GET", "/api/provisioning/pairing"}} {
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, local(offer[0], offer[1], ""))
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
			t.Fatalf("a front end answered %s %s: %d %s", offer[0], offer[1], w.Code, w.Body)
		}
	}
	nothingWasMadeOn(t, s)
	if id, _ := s.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a front end holds an identity: %+v", id)
	}
}

// takesNoWordsToSealABackupWith fails unless s refuses an export that brings
// recovery words, or the seed they make, and writes no archive for it.
func takesNoWordsToSealABackupWith(t *testing.T, s *CoreServer) {
	t.Helper()
	seed := base64.StdEncoding.EncodeToString(thePhrasesSeed(t))
	for name, secret := range map[string]string{
		"words.iab": `"mnemonic":"` + sealTestMnemonic + `"`,
		"seed.iab":  `"bip39_seed_b64":"` + seed + `"`,
	} {
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"`+name+`",`+secret+`}`))
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
			t.Fatalf("%s sealed %s: %d %s", s.DeviceKind(), name, w.Code, w.Body)
		}
		if _, err := os.Stat(filepath.Join(s.DataDir, "exports", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s wrote %s: %v", s.DeviceKind(), name, err)
		}
	}
}

// A machine that holds an organisation's identity seals its backups to its
// owners' keys, and never with recovery words, its owner's included.
func TestAnOwnedMachineSealsNoBackupWithRecoveryWords(t *testing.T) {
	m, _ := anOwnedMachine(t)
	takesNoWordsToSealABackupWith(t, m)

	w := httptest.NewRecorder()
	m.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"plain.iab"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("an owned machine wrote no backup when sent no words: %d %s", w.Code, w.Body)
	}
}

// A core that holds a root seed or an identity and was told no kind does not
// serve, and says the kind is missing and how to declare it. Told its kind,
// the same data serves. Started as a front end it would silently be unable to
// sign; guessing the other way could make a seed where a person's belongs.
func TestACoreToldNoKindThatHoldsSomethingDoesNotServe(t *testing.T) {
	for what, dir := range map[string]string{
		"a root seed": aDirectoryHoldingASeed(t),
		"an identity": aDirectoryHoldingAnIdentity(t),
	} {
		t.Run(what, func(t *testing.T) {
			_, err := aCoreOver(t, dir, devicekind.Undeclared)
			refused := theKindRefusal(t, err)
			if refused.Code != codeKindNotDeclared {
				t.Fatalf("refused as %q, want %q", refused.Code, codeKindNotDeclared)
			}
			for _, says := range []string{what, devicekind.EnvVar, string(devicekind.PersonsDevice), string(devicekind.Machine), string(devicekind.FrontEndOnly)} {
				if !strings.Contains(refused.Error(), says) {
					t.Fatalf("the refusal does not say %q: %v", says, refused)
				}
			}
			// Declared a front end, it holds what a front end never does.
			_, err = aCoreOver(t, dir, devicekind.FrontEndOnly)
			if refused := theKindRefusal(t, err); refused.Code != codeKindDoesNotFit {
				t.Fatalf("declared a front end, refused as %q, want %q", refused.Code, codeKindDoesNotFit)
			}
			// Told what it is, it serves what it holds, and nothing was changed
			// by the refusals.
			s, err := aCoreOver(t, dir, devicekind.Machine)
			if err != nil {
				t.Fatalf("told its kind, the core did not serve: %v", err)
			}
			if s.DeviceKind() != devicekind.Machine {
				t.Fatalf("it serves as %q", s.DeviceKind())
			}
		})
	}
}

// The core's own binary reads the kind from its environment. A value that is
// none of the three is refused, never taken for no declaration: a misspelt
// "machine" would otherwise start a machine as a front end that makes nothing.
func TestTheKindIsReadFromTheEnvironmentAndAMisspeltOneIsRefused(t *testing.T) {
	for _, kind := range []devicekind.Kind{devicekind.PersonsDevice, devicekind.Machine, devicekind.FrontEndOnly} {
		t.Setenv(devicekind.EnvVar, " "+string(kind)+"\n")
		if got := DefaultConfig().DeviceKind; got != kind {
			t.Fatalf("%s=%q was read as %q", devicekind.EnvVar, kind, got)
		}
	}
	t.Setenv(devicekind.EnvVar, "")
	if got := DefaultConfig().DeviceKind; got != devicekind.Undeclared {
		t.Fatalf("no declaration was read as %q", got)
	}

	// A program that sets the kind itself, with a space or a line end around
	// it, serves as the kind it names and not as one nobody knows.
	padded, err := aCoreOver(t, t.TempDir(), " machine\n")
	if err != nil || padded.DeviceKind() != devicekind.Machine {
		t.Fatalf("a padded kind: %v, serves as %q", err, padded.DeviceKind())
	}

	t.Setenv(devicekind.EnvVar, "machnie")
	cfg := DefaultConfig()
	cfg.DataDir, cfg.Port, cfg.LocalOwnerSecret = t.TempDir(), 0, testOwnerSecret
	s, err := New(cfg)
	if err == nil {
		s.Stop()
		t.Fatalf("a misspelt kind served as %q", s.DeviceKind())
	}
	if refused := theKindRefusal(t, err); !strings.Contains(refused.Error(), "machnie") {
		t.Fatalf("the refusal does not say what was declared: %v", refused)
	}
}

// Each kind takes only its own acts. Act 1 (a person's seed arrives) is taken
// on a person's device and refused by its code on the other two. Act 2 (a
// machine makes its own seed at its first start) happens on a machine and on
// neither of the others.
func TestEachKindOfDeviceTakesOnlyItsOwnActs(t *testing.T) {
	rl := aPhonesWorld(t)
	for _, c := range []struct {
		kind              devicekind.Kind
		makesASeedAtStart bool
		takesAPersonsSeed bool
	}{
		{devicekind.PersonsDevice, false, true},
		{devicekind.Machine, true, false},
		{devicekind.FrontEndOnly, false, false},
	} {
		t.Run(string(c.kind), func(t *testing.T) {
			s := aStartedCore(t, rl, c.kind)
			if c.makesASeedAtStart {
				s.waitForRelay(t)
			} else {
				s.waitUntilTheRelayWaits(t)
			}
			if made := secureenclave.ARootSeedIsStored(s.DataDir); made != c.makesASeedAtStart {
				t.Fatalf("a root seed made at the first start: %v, want %v", made, c.makesASeedAtStart)
			}
			if c.makesASeedAtStart && !secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
				t.Fatal("the seed a machine made is not recorded as its own")
			}
			before, _ := secureenclave.LoadRootSeed(s.DataDir)

			w := handsOver(t, s)
			if c.takesAPersonsSeed {
				if w.Code != http.StatusCreated {
					t.Fatalf("a person's seed was not taken: %d %s", w.Code, w.Body)
				}
				holdsTheWordsSeed(t, s)
				return
			}
			if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
				t.Fatalf("a person's seed on %s: %d %s", c.kind, w.Code, w.Body)
			}
			// Nor the words that make it.
			if w := holdsThePhrase(t, s, sealTestMnemonic, false); w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
				t.Fatalf("a person's recovery words on %s: %d %s", c.kind, w.Code, w.Body)
			}
			// Nor the messaging seed they make, nor either to seal a backup with.
			w = httptest.NewRecorder()
			s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/messaging-seed", `{"seed_hex":"`+strings.Repeat("07", 32)+`"}`))
			if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
				t.Fatalf("a messaging seed on %s: %d %s", c.kind, w.Code, w.Body)
			}
			takesNoWordsToSealABackupWith(t, s)
			if after, _ := secureenclave.LoadRootSeed(s.DataDir); !bytes.Equal(after, before) {
				t.Fatal("the stored seed changed")
			}
			if secureenclave.SeedCameFromAPhrase(s.DataDir) {
				t.Fatal("a seed is recorded as a person's on a device that takes none")
			}
		})
	}
}

// A machine that started once does not make a seed again: its second start
// reads the one it made. And a machine that holds an identity makes none.
func TestAMachineMakesItsSeedOnceAndNoneOnceItHoldsAnIdentity(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	first, err := aCoreOver(t, dir, devicekind.Machine)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		t.Fatal(err)
	}
	made, err := secureenclave.LoadRootSeed(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		t.Fatal(err)
	}
	if again, _ := secureenclave.LoadRootSeed(dir); !bytes.Equal(again, made) {
		t.Fatal("a second start made another seed")
	}

	// A machine with an identity and no seed (its seed was lost) makes none:
	// a new seed would not make its identity's key.
	held := aDirectoryHoldingAnIdentity(t)
	s, err := aCoreOver(t, held, devicekind.Machine)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		t.Fatal(err)
	}
	if secureenclave.ARootSeedIsStored(held) {
		t.Fatal("a machine that holds an identity made a root seed")
	}
}

// On a person's device the two routes that offer a machine to be owned are
// refused, by their code, and make nothing. On a machine that waits to be
// owned they answer.
func TestTheOfferRoutesAreRefusedOnAPersonsDeviceAndAnsweredOnAMachine(t *testing.T) {
	rl := aPhonesWorld(t)
	resetPairingOfferForTest()
	t.Cleanup(resetPairingOfferForTest)
	offers := [][2]string{{"POST", "/api/pairing/begin"}, {"GET", "/api/provisioning/pairing"}}

	phone := aStartedDevice(t, rl)
	for _, when := range []string{"before the handover", "holding its person's seed"} {
		for _, offer := range offers {
			w := httptest.NewRecorder()
			phone.buildRouter().ServeHTTP(w, local(offer[0], offer[1], ""))
			if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeNotOnThisKindOfDevice {
				t.Fatalf("%s %s on a person's device, %s: %d %s", offer[0], offer[1], when, w.Code, w.Body)
			}
		}
		if when == "before the handover" {
			nothingWasMadeOn(t, phone)
			if w := handsOver(t, phone); w.Code != http.StatusCreated {
				t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
			}
		}
	}
	// Refused, they left nothing a seed makes: no offer, no identifier, no
	// founding begun.
	if minted, _ := phone.readMintedPairwise(); len(minted) != 0 {
		t.Fatalf("an identifier was minted for an offer that was refused: %v", minted)
	}
	if _, err := phone.DataStore.LiveFoundingExchange(); !errors.Is(err, store.ErrNoSuchExchange) {
		t.Fatalf("a founding was begun on a person's device: %v", err)
	}

	machine := aStartedMachine(t, rl)
	for _, offer := range offers {
		w := httptest.NewRecorder()
		machine.buildRouter().ServeHTTP(w, local(offer[0], offer[1], ""))
		if codeOfTheAnswer(w) == codeNotOnThisKindOfDevice {
			t.Fatalf("%s %s was refused on a machine that waits to be owned: %d %s", offer[0], offer[1], w.Code, w.Body)
		}
	}
}

// A restore by the words brings a seed by the act that fits the archive, and
// only a person's device takes one. A front end refuses every archive as the
// wrong kind of device, before it is opened, and a machine takes no restore by
// the words at all. An archive that carries a machine's seed, whether or not
// its log names owners, is refused on a person's device as one its owners
// approve the restore of (ADR-029 Amendment 12). Refused at the start, by its
// code, with nothing written.
func TestARestoreIsRefusedOnAKindOfDeviceThatDoesNotTakeItsSeed(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	personsArchive, _ := theCopyKeptOnTheDevice(t, person, "a-persons.iab")
	machine, ownerSeed := anOwnedMachine(t)
	machinesArchive := aScheduledArchive(t, machine, ownerSeed)
	// A machine whose log names no owners still carries a seed of its own.
	unnamed, unnamedOwnerSeed := anOwnedMachineNaming(t, 0, nil)
	unnamedArchive := aScheduledArchive(t, unnamed, unnamedOwnerSeed)

	for _, c := range []struct {
		what    string
		onto    func(*testing.T) *CoreServer
		archive []byte
		code    string
	}{
		{"a person's archive onto a machine", aFreshMachine, personsArchive, recovery.CodeTheOwnersApproveThisRestore},
		{"a person's archive onto a front end", aFreshFrontEnd, personsArchive, recovery.CodeNotOnThisKindOfDevice},
		{"a machine's archive onto a person's device", aFreshPersonsDevice, machinesArchive, recovery.CodeTheOwnersApproveThisRestore},
		{"a machine's archive onto a front end", aFreshFrontEnd, machinesArchive, recovery.CodeNotOnThisKindOfDevice},
		{"the archive of a machine whose log names no owners onto a person's device", aFreshPersonsDevice, unnamedArchive, recovery.CodeTheOwnersApproveThisRestore},
	} {
		t.Run(c.what, func(t *testing.T) {
			onto := c.onto(t)
			before, _ := secureenclave.LoadRootSeed(onto.DataDir)
			w := restoreThrough(t, onto, c.archive, sealTestMnemonic)
			if w.Code == http.StatusOK || codeOfTheAnswer(w) != c.code {
				t.Fatalf("%s: %d %s", c.what, w.Code, w.Body)
			}
			if id, _ := onto.DataStore.GetIdentity(); id != nil {
				t.Fatalf("an identity was written: %+v", id)
			}
			if after, _ := secureenclave.LoadRootSeed(onto.DataDir); !bytes.Equal(after, before) {
				t.Fatal("the stored seed changed")
			}
			if onto.aRestoreSetSomethingAside() {
				t.Fatal("something was set aside for a restore that was refused")
			}
		})
	}
}

func aFreshFrontEnd(t *testing.T) *CoreServer {
	t.Helper()
	return aFreshCoreOfKind(t, devicekind.FrontEndOnly)
}

// The route that saved an identity record straight from its request body is
// gone: nothing answers it.
func TestTheRouteThatStoredAnIdentityFromItsBodyIsGone(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	w := httptest.NewRecorder()
	phone.buildRouter().ServeHTTP(w, local("POST", "/api/store/identity",
		`{"aid":"EAnIdentityNothingProved0000000000000000000","public_key":"DKey"}`))
	// The owner at this computer is refused it as a route nobody knows.
	if w.Code < 400 || w.Code >= 500 || !strings.Contains(w.Body.String(), "known route") {
		t.Fatalf("the store-identity route answered %d %s", w.Code, w.Body)
	}
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an identity was recorded with nothing proved: %+v", id)
	}
}
