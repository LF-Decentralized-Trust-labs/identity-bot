package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// The claim names its owner bytes beside its keys and signs them; the text
// names them only where they are sent.
func TestAClaimCarriesAndSignsItsOwnerBytes(t *testing.T) {
	_, owner, c := aClaimToRefuse(t, false)
	id, _, err := owner.DataStore.MachineOwnerIdentity(c.attempt.OwnerAID)
	if err != nil || id.KeyScheme != 1 || len(id.KeyBytes) != backup.OwnerBytesLen {
		t.Fatalf("the owner identity was not made from a draw: %+v %v", id, err)
	}
	if len(c.req.BackupSealOwnerBytesB64) != 1 || c.req.BackupSealOwnerBytesB64[0] != backup.EncodeB64(id.KeyBytes) {
		t.Fatalf("the claim does not carry the owner identity's bytes: %v", c.req.BackupSealOwnerBytesB64)
	}
	text, err := prepareFoundingText(c.req, c.offer, "prepare_founding")
	if err != nil || !bytes.Contains(text, []byte(`"backup_seal_owner_bytes_b64"`)) {
		t.Fatalf("the owner bytes are not in what the claimer signs: %s", text)
	}
	withoutThem := c.req
	withoutThem.BackupSealOwnerBytesB64 = nil
	old, _ := prepareFoundingText(withoutThem, c.offer, "prepare_founding")
	if bytes.Contains(old, []byte("backup_seal_owner_bytes_b64")) {
		t.Fatal("a claim without owner bytes signs a text that names them")
	}
}

// A claim whose keys come without owner bytes, or whose owner bytes do not go
// one with each key, is refused before anything is prepared; a claim that
// changes them after signing is refused as unsigned.
func TestAClaimWhoseOwnerBytesDoNotGoWithItsKeysIsRefused(t *testing.T) {
	for name, change := range map[string]func(*aClaim){
		"one too many": func(c *aClaim) {
			c.req.BackupSealOwnerBytesB64 = append(c.req.BackupSealOwnerBytesB64, backup.EncodeB64(bytes.Repeat([]byte{1}, 32)))
		},
		"too short": func(c *aClaim) { c.req.BackupSealOwnerBytesB64 = []string{backup.EncodeB64([]byte{1, 2})} },
		"none":      func(c *aClaim) { c.req.BackupSealOwnerBytesB64 = nil },
		"empty":     func(c *aClaim) { c.req.BackupSealOwnerBytesB64 = []string{""} },
	} {
		t.Run(name, func(t *testing.T) {
			m, owner, c := aClaimToRefuse(t, false)
			change(&c)
			refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusBadRequest, "")
		})
	}
	t.Run("changed after signing", func(t *testing.T) {
		m, _, c := aClaimToRefuse(t, false)
		c.req.BackupSealOwnerBytesB64 = []string{backup.EncodeB64(bytes.Repeat([]byte{9}, 32))}
		refusedNothingPrepared(t, m, c, http.StatusForbidden, "")
	})
}

// With no witness to name, no owner identity is made: an owner identity is
// relied on by the machine it owns, and one nobody witnessed could be forked
// with nobody to notice.
func TestAnOwnerIdentityNeedsAWitness(t *testing.T) {
	s := adoptingOwner(t)
	prior := witness.BootstrapWitnesses
	witness.BootstrapWitnesses = nil
	t.Cleanup(func() { witness.BootstrapWitnesses = prior })
	rec := httptest.NewRecorder()
	s.handleMintMachineOwner(rec, httptest.NewRequest(http.MethodPost, "/api/machines/owner-identity", nil))
	var refused ErrorResponse
	_ = json.NewDecoder(rec.Body).Decode(&refused)
	if rec.Code != http.StatusServiceUnavailable || refused.Code != codeOwnerIdentityNeedsAWitness {
		t.Fatalf("an owner identity with no witness was answered %d %+v", rec.Code, refused)
	}
	if ids, _ := s.DataStore.MachineOwnerIdentities(); len(ids) != 0 {
		t.Fatalf("an owner identity was kept with no witness: %+v", ids)
	}
}

// An owner's device opens a machine's archive as the words alone would, from
// the owner bytes in the slot's header, and then refuses a header whose bytes
// are not those of the owner identity it holds for that machine: a key the
// owner's root makes from other bytes is not the key this owner gave it.
func TestAnOwnersDeviceRefusesAHeaderNamingOtherOwnerBytes(t *testing.T) {
	w := aCheckOfABackup(t)
	other := bytes.Repeat([]byte{0x7a}, backup.OwnerBytesLen)
	root, err := secureenclave.LoadRootSeed(w.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := keyderivation.MachineOwnerSealKey(root, other)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := w.machine.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetSealRecipients([]string{backup.EncodeB64(pub)}, []string{backup.EncodeB64(other)})
	if err := w.machine.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	w.archive = aScheduledArchive(t, w.machine, w.ownerSeed)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	if st, out := w.looked(t, code); st != http.StatusUnprocessableEntity || out["code"] != "header_names_other_owner_bytes" {
		t.Fatalf("a header naming other owner bytes was answered %d %v", st, out)
	}
}

// An owner identity whose founding no named witness holds is not handed out,
// and is not kept either: nothing lists an identity that was never given. Its
// draw stays recorded, so its bytes are never drawn again.
func TestAnOwnerIdentityNoWitnessHoldsIsNotKept(t *testing.T) {
	wit := aBootstrapWitness(t)
	real := witness.BootstrapWitnesses()
	// It answers who it is, so it is named, and refuses every event.
	refusing := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/health" {
			_ = json.NewEncoder(rw).Encode(map[string]any{"service_aid": wit.peer.witnessKey})
			return
		}
		http.Error(rw, "refused", http.StatusServiceUnavailable)
	}))
	t.Cleanup(refusing.Close)
	pool := []witness.BootstrapWitness{real[0]}
	pool[0].URL = refusing.URL
	witness.BootstrapWitnesses = func() []witness.BootstrapWitness { return pool }
	priorWait := ownerIdentityReceiptWait
	ownerIdentityReceiptWait = 2 * time.Second
	t.Cleanup(func() { ownerIdentityReceiptWait = priorWait })

	s := adoptingOwner(t)
	if _, _, err := s.mintAMachineOwnerIdentity("machine-owner", ""); !errors.Is(err, errNoWitnessForThisIdentifier) {
		t.Fatalf("an owner identity no witness holds was answered %v", err)
	}
	if ids, _ := s.DataStore.MachineOwnerIdentities(); len(ids) != 0 {
		t.Fatalf("an owner identity never handed out is kept: %+v", ids)
	}
}
