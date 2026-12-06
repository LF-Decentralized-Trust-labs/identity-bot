package server

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// Every place a key is made from a record refuses a record made at an index of
// the earlier tree (scheme 0), and says that is why (ADR-089 Amendment 1,
// decision 13).
func TestARecordOfTheEarlierSchemeIsRefusedWhereItsKeyWouldBeMade(t *testing.T) {
	s := aFreshPersonsDevice(t)
	root := bytes.Repeat([]byte{0x42}, keyderivation.RootSize)
	if _, err := secureenclave.StoreIdentityRootSeed(s.DataDir, root); err != nil {
		t.Fatal(err)
	}
	someBytes := bytes.Repeat([]byte{7}, backup.OwnerBytesLen)
	owner := store.MachineOwnerIdentity{AID: "EOwnerAtAnIndex", KeyScheme: 0, KeyBytes: someBytes}

	for name, make := range map[string]func() error{
		"ownerIdentitySigningSeed": func() error {
			_, err := s.ownerIdentitySigningSeed(owner)
			return err
		},
		"ownerSealKeyOf": func() error {
			_, _, _, err := ownerSealKeyOf(root, owner)
			return err
		},
		"witnessSeedOf": func() error {
			_, err := witnessSeedOf(root, witnessKeyRecord{AID: "BWitness", Scheme: 0})
			return err
		},
		"logSignerKeys": func() error {
			_, _, _, err := logSignerKeys(s.DataDir, root, coretypes.LogSignerRecord{AID: "ESigner", Scheme: 0})
			return err
		},
		"relayEnrolmentSeed": func() error {
			_, err := relayEnrolmentSeed(root, &storedRelayEnrollment{AID: "ERelay", BaseURL: "https://relay.example", Scheme: 0})
			return err
		},
		"contactSigningSeed": func() error {
			_, err := contactSigningSeed(root, store.ContactRecord{AID: "EPeer", RelationshipAID: "EOurs", KeyScheme: 0})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := make(); !errors.Is(err, keyderivation.ErrEarlierScheme) {
				t.Fatalf("a record of the earlier scheme was answered %v", err)
			}
		})
	}
}

// An owner's device asked to approve a restore for an owner identity made at
// an index refuses it as one it cannot open, and says why.
func TestARestoreForAnOwnerIdentityOfTheEarlierSchemeIsRefused(t *testing.T) {
	w := aCheckOfABackup(t)
	sq, ok := w.owner.DataStore.(*store.SQLiteStore)
	if !ok {
		t.Skip("the owner's store is not the SQLite store")
	}
	if _, err := sq.DB().Exec(`UPDATE machine_owner_identities SET key_scheme = 0`); err != nil {
		t.Fatal(err)
	}
	w.archive = aScheduledArchive(t, w.machine, w.ownerSeed)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != 200 {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	st, out := w.looked(t, code)
	detail, _ := out["details"].(string)
	if st != 422 || out["code"] != "cannot_open" || !strings.Contains(detail, keyderivation.ErrEarlierScheme.Error()) {
		t.Fatalf("a restore for an owner identity of the earlier scheme was answered %d %v", st, out)
	}
}

// An Identity Agent holding any state made at an index of the earlier tree does
// not start, and says what it holds and what to do; one holding none starts.
func TestAnIdentityAgentHoldingStateFromBeforeThisKeyDesignDoesNotStart(t *testing.T) {
	writeFile := func(t *testing.T, path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	execSQL := func(t *testing.T, s *CoreServer, q string) {
		t.Helper()
		sq, ok := s.DataStore.(*store.SQLiteStore)
		if !ok {
			t.Skip("the store is not the SQLite store")
		}
		if _, err := sq.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		hold func(t *testing.T, s *CoreServer)
		says string
	}{
		"an owner identity": {func(t *testing.T, s *CoreServer) {
			execSQL(t, s, `INSERT INTO machine_owner_identities (aid, key_index) VALUES ('EOld', 5)`)
		}, "owner identities made at an index"},
		"a contact": {func(t *testing.T, s *CoreServer) {
			execSQL(t, s, `INSERT INTO contacts (aid, relationship_aid, relationship_index) VALUES ('EPeer', 'EOurs', 3)`)
		}, "contacts whose identifier of ours was made at an index"},
		"an asset": {func(t *testing.T, s *CoreServer) {
			writeFile(t, filepath.Join(s.DataDir, "assets.json"),
				`{"a1":{"id":"a1","signing_index":4},"a2":{"id":"a2","key_scheme":1}}`)
		}, "assets whose key was made at an index (1)"},
		"a relay enrolment": {func(t *testing.T, s *CoreServer) {
			writeFile(t, filepath.Join(s.DataDir, relayEnrollmentFileName),
				`{"base_url":"https://relay.example","aid":"ERelay","index":2}`)
		}, "URL relay enrolment made at an index"},
		"a witnessing key": {func(t *testing.T, s *CoreServer) {
			writeFile(t, s.witnessKeyPath(), `{"aid":"BWitness","index":1}`)
		}, "a witnessing key made at an index"},
		"a log signer": {func(t *testing.T, s *CoreServer) {
			writeFile(t, filepath.Join(s.DataDir, "invocation_signer.json"), `{"aid":"ESigner","index":1}`)
		}, "a log signer made at an index"},
	} {
		t.Run(name, func(t *testing.T) {
			s := aFreshPersonsDevice(t)
			if err := s.stateFromBeforeThisKeyDesign(); err != nil {
				t.Fatalf("an Identity Agent holding nothing from before was refused: %v", err)
			}
			c.hold(t, s)
			err := s.Start()
			if !errors.Is(err, store.ErrStateFromBeforeThisKeyDesign) || !strings.Contains(err.Error(), c.says) ||
				!strings.Contains(err.Error(), "Found it again") {
				t.Fatalf("an Identity Agent holding %s was answered %v", name, err)
			}
			if s.listener != nil {
				t.Fatal("an Identity Agent that was refused is listening")
			}
		})
	}
}

// State made by this key design is not taken for earlier state: an Identity
// Agent holding a current contact, owner identity, asset, URL relay
// enrolments, witnessing key and log signer passes the check.
func TestStateMadeByThisKeyDesignIsNotRefusedAtStart(t *testing.T) {
	s := aFreshPersonsDevice(t)
	sq, ok := s.DataStore.(*store.SQLiteStore)
	if !ok {
		t.Skip("the store is not the SQLite store")
	}
	contactBytes, ownerBytes := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	for _, b := range [][]byte{contactBytes, ownerBytes} {
		if err := sq.RecordDraw(1, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := sq.GiveContactItsKey(store.ContactRecord{AID: "EPeer", RelationshipAID: "EOurs", KeyScheme: 1, KeyBytes: contactBytes}); err != nil {
		t.Fatal(err)
	}
	if err := sq.SaveContact(store.ContactRecord{AID: "EOther", Alias: "no identifier of ours"}); err != nil {
		t.Fatal(err)
	}
	if err := sq.RememberDrawnMachineOwnerIdentity("EOwner", ownerBytes, "machine"); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(s.DataDir, "assets.json"):                 `{"a1":{"id":"a1","key_scheme":1},"a2":{"id":"a2","public_key":"Dheld"}}`,
		filepath.Join(s.DataDir, relayEnrollmentFileName):       `{"base_url":"https://relay.example","aid":"ERelay","scheme":1,"purpose":4}`,
		filepath.Join(s.DataDir, publicRelayEnrollmentFileName): `{"base_url":"https://relay.example","aid":"EPublic","scheme":1,"purpose":4}`,
		s.witnessKeyPath(): `{"aid":"BWitness","scheme":1,"bytes_b64":"AAAA"}`,
		filepath.Join(s.DataDir, "invocation_signer.json"): `{"aid":"ESigner","scheme":1}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.stateFromBeforeThisKeyDesign(); err != nil {
		t.Fatalf("state made by this key design was refused: %v", err)
	}
}

// A relay enrolment recorded at an index is not replaced by a new one, which
// would give the Identity Agent another address at the relay without a word to
// anybody holding the old one.
func TestARelayEnrolmentOfTheEarlierSchemeIsNotQuietlyReplaced(t *testing.T) {
	s := aFreshMachine(t)
	path := filepath.Join(s.DataDir, relayEnrollmentFileName)
	before := `{"base_url":"https://relay.example","aid":"ERelay","index":2}`
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadRelayEnrolment(privateRelay, "https://relay.example"); !errors.Is(err, keyderivation.ErrEarlierScheme) {
		t.Fatalf("a relay enrolment of the earlier scheme was answered %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != before {
		t.Fatalf("the record was replaced: %s", after)
	}
}
