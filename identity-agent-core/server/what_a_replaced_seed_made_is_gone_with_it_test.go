package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"

	"identity-agent-core/backup"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/vault"
)

// aVaultOpenedAfresh is the credential vault of dir as a core started again
// opens it: a new vault on the same directory, with the key the stored seed
// derives.
func aVaultOpenedAfresh(dir string) *vault.CredentialVault {
	v := vault.NewCredentialVault(dir)
	v.SetKeyProvider(func() ([]byte, error) {
		root, err := secureenclave.LoadRootSeed(dir)
		if err != nil {
			return nil, err
		}
		return backup.DeriveVaultKEK(root)
	})
	return v
}

// What a front end asks its core before it hands the seed over, on a first
// launch and on the recovery screen. None of it leaves anything the handoff
// has to refuse for.
func asksWhatAFrontEndAsksBeforeTheHandoff(t *testing.T, s *CoreServer) {
	t.Helper()
	rt := s.buildRouter()
	for _, c := range [][2]string{
		{"GET", "/api/health"}, {"GET", "/api/local-owner/proof?nonce=0123456789abcdef0123"},
		{"DELETE", "/api/controller/front-end-for"}, {"POST", "/api/measurement-list"},
		{"GET", "/api/identity"}, {"GET", "/api/security/enclave"},
		{"GET", "/api/recovery/sessions"}, {"GET", "/api/backup/status"}, {"GET", "/api/keystore/root-seed"},
	} {
		body := ""
		if c[0] == "POST" {
			body = `{}`
		}
		rt.ServeHTTP(httptest.NewRecorder(), local(c[0], c[1], body))
	}
}

// A person founds on a phone whose core had started, stores a credential, and
// the core is started again: the credential is read. The vault's key is the
// one the seed in force derives, not one kept from the seed given up.
func TestACredentialStoredAfterTheHandoffIsReadAfterARestart(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	asksWhatAFrontEndAsksBeforeTheHandoff(t, phone)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken after what a front end asks first: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	if err := phone.Vault.SetCredential("example", []string{"example.com"}, map[string]string{"Authorization": "Bearer x"}); err != nil {
		t.Fatalf("storing a credential: %v", err)
	}
	again := aVaultOpenedAfresh(phone.DataDir)
	if err := again.Writable(); err != nil {
		t.Fatalf("after a restart the vault written after the handoff does not open: %v", err)
	}
	if !again.HasService("example") {
		t.Fatal("the credential stored after the handoff is gone after a restart")
	}
}

// The same on a device an identity was recovered onto: what is stored in the
// vault after the restore is read after a restart, whatever read the vault
// before the restore.
func TestACredentialStoredAfterARestoreIsReadAfterARestart(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	first, _ := theCopyKeptOnTheDevice(t, phone, "kept-first.iab")

	tablet := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, tablet)
	_ = tablet.Vault.ListServices() // the vault is read, as a screen that lists it would
	if w := restoreThrough(t, tablet, first, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if err := tablet.Vault.SetCredential("example", []string{"example.com"}, map[string]string{"Authorization": "Bearer x"}); err != nil {
		t.Fatalf("storing a credential after the restore: %v", err)
	}
	again := aVaultOpenedAfresh(tablet.DataDir)
	if err := again.Writable(); err != nil {
		t.Fatalf("after a restore and a restart the vault does not open: %v", err)
	}
	if !again.HasService("example") {
		t.Fatal("the credential stored after the restore is gone after a restart")
	}
}

// A vault that holds anything is sealed under the seed, so the seed stays:
// also where what it holds is not a service credential.
func TestAPersonsSeedIsRefusedWhereTheVaultHoldsAnything(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	own, _ := secureenclave.LoadRootSeed(phone.DataDir)
	if err := phone.Vault.SetKept(vault.KeptRef("a-kept-secret"), "note", "x"); err != nil {
		t.Fatalf("keeping a secret: %v", err)
	}
	refusedAsADifferentSeed(t, phone, handsOver(t, phone), own)
}

// A device that enrolled with one relay and then with another before its
// person founded (the relay it is told to use changed) is still handed its
// person's seed, and nothing it published from the old seed is published after.
func TestADeviceThatEnrolledTwiceBeforeFoundingTakesItsPersonsSeed(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	first, _, _ := loadRelayEnrollment(phone.DataDir, privateRelay.record)
	rl2 := relaytest.New(relayproto.ModePrivate)
	t.Cleanup(rl2.Close)
	t.Setenv("RELAY_BASE_URL", rl2.URL())
	phone.relayTLS, phone.relayClient = rl2.TLS(), rl2.Client()
	phone.nextRelayGeneration()
	phone.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { phone.startRelayUnder(ctx) })
	var second *storedRelayEnrollment
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, found, _ := loadRelayEnrollment(phone.DataDir, privateRelay.record)
		if found && rec.AID != first.AID {
			second = rec
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the device did not enrol with the second relay")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the person's seed was refused: %d %s", w.Code, w.Body)
	}
	for _, aid := range []string{first.AID, second.AID} {
		if _, published := phone.getPairwiseKey(aid); published {
			t.Fatalf("%s, made from the seed given up, is still published", aid)
		}
	}
	phone.pairwiseFileMu.Lock()
	minted, err := phone.readMintedPairwise()
	phone.pairwiseFileMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, aid := range []string{first.AID, second.AID} {
		if _, kept := minted[aid]; kept {
			t.Fatalf("%s, made from the seed given up, is still in the record of minted identifiers", aid)
		}
	}
}

// Messaging keys prepared from the machine's own seed are an anchor a
// founding may commit to, so the seed stays.
func TestAPersonsSeedIsRefusedOnceMessagingKeysWerePreparedFromTheMachinesOwn(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	own, _ := secureenclave.LoadRootSeed(phone.DataDir)
	w := httptest.NewRecorder()
	phone.buildRouter().ServeHTTP(w, local("POST", "/api/messaging-keys/prepare", `{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("preparing messaging keys: %d %s", w.Code, w.Body)
	}
	refusedAsADifferentSeed(t, phone, handsOver(t, phone), own)
}

// An archive locked under a seed the request gave is said to open only on
// this device only where that seed is the one this device stores. Given the
// seed the recovery words produce, the words open it, and it is not said.
func TestAnArchiveLockedUnderTheWordsSeedIsNotSaidToOpenOnlyHere(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	aMachineThatMayFound(t)
	s := aCoreThatHoldsItsKey(t)
	if _, err := ensureRootSeed(s.DataDir); err != nil {
		t.Fatal(err)
	}
	foundsWithTheWordsKey(t, s)
	for name, body := range map[string]string{
		"the words' seed": `{"dest_path":"b.iab","bip39_seed_b64":"` + base64.StdEncoding.EncodeToString(thePhrasesSeed(t)) + `"}`,
		"the words":       `{"dest_path":"c.iab","mnemonic":"` + sealTestMnemonic + `"}`,
	} {
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", body))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: export: %d %s", name, w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		raw, _ := os.ReadFile(out["path"].(string))
		if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
			t.Fatalf("%s: the words do not open it: %v", name, err)
		}
		if _, said := out["opens_only_on_this_device"]; said {
			t.Fatalf("%s: said to open only on this device, and the words open it", name)
		}
	}
	// With a passphrase beside the stored seed it still opens only here.
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"a.iab","passphrase":"correct horse battery staple 42"}`))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if _, said := out["opens_only_on_this_device"]; w.Code != http.StatusOK || !said {
		t.Fatalf("a passphrase beside this device's own seed: %d, said only-here %v", w.Code, said)
	}
}
