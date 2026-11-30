package backup

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An owned machine cannot reopen what it sends, so each archive is checked at
// creation with its content key, on the finished bytes, before that key is
// wiped. Status then reports it verified, says how, and can read green.
func TestAnOwnedMachinesArchiveIsVerifiedAtCreation(t *testing.T) {
	svc, dest := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	cfg.Destinations[0].Elsewhere = true
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var seenKey []byte
	var keyCopy []byte
	beforeTheCheckAtCreation = func(_, bek []byte, _ *PayloadBundle) {
		seenKey = bek
		keyCopy = append([]byte(nil), bek...)
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	r, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByContentKeyAtCreation || r.VerifiedAt == "" {
		t.Fatalf("not verified at creation: %q %q", r.VerifiedBy, r.VerifiedAt)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifiedBy != VerifiedByContentKeyAtCreation || st.LastVerifiedAt == "" || st.Health != "green" {
		t.Fatalf("status: verified by %q at %q, health %s (%s / %s)",
			st.VerifiedBy, st.LastVerifiedAt, st.Health, st.Protection, st.LocalDisaster)
	}
	if _, _, err := OpenArchive(r.Bytes, OpenRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("the owner's phrase does not open it: %v", err)
	}

	// The content key is wiped, and appears nowhere it could be read back.
	if len(keyCopy) != BEKLen || bytes.Equal(keyCopy, make([]byte, BEKLen)) {
		t.Fatal("the check never saw a content key")
	}
	if !bytes.Equal(seenKey, make([]byte, BEKLen)) {
		t.Fatal("the content key was not wiped after the check")
	}
	statusJSON, _ := json.Marshal(st)
	deltaState, _ := os.ReadFile(filepath.Join(svc.DataDir, "backup_delta_state.json"))
	sent, _ := os.ReadDir(dest)
	var sentBytes []byte
	for _, e := range sent {
		b, _ := os.ReadFile(filepath.Join(dest, e.Name()))
		sentBytes = append(sentBytes, b...)
	}
	forms := [][]byte{keyCopy, []byte(base64.StdEncoding.EncodeToString(keyCopy)),
		[]byte(base64.RawURLEncoding.EncodeToString(keyCopy)), []byte(hex.EncodeToString(keyCopy))}
	for where, b := range map[string][]byte{
		"the archive": r.Bytes, "what was sent": sentBytes, "the delta state": deltaState,
		"status": statusJSON, "the log": logged.Bytes(),
	} {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Fatalf("the content key is in %s", where)
			}
		}
	}
}

// A body that does not decrypt, or that does not hold what was collected,
// fails the check: nothing is kept and nothing reaches a destination.
func TestAnArchiveThatFailsTheCheckAtCreationGoesNowhere(t *testing.T) {
	for name, spoil := range map[string]func(raw, bek []byte, collected *PayloadBundle){
		"ciphertext": func(raw, _ []byte, _ *PayloadBundle) { raw[len(raw)-1] ^= 0xff },
		"a section": func(_, _ []byte, collected *PayloadBundle) {
			for k := range collected.Sections {
				collected.Sections[k] = append([]byte("not "), collected.Sections[k]...)
				return
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, dest := anOwnedService(t)
			beforeTheCheckAtCreation = spoil
			t.Cleanup(func() { beforeTheCheckAtCreation = nil })
			_, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
			if err == nil || !strings.Contains(err.Error(), "not kept") {
				t.Fatalf("a spoiled archive passed: %v", err)
			}
			if entries, _ := os.ReadDir(dest); len(entries) != 0 {
				t.Fatalf("a spoiled archive reached the destination")
			}
		})
	}
}

// The owner's copy is checked the same way.
func TestTheOwnersCopyIsVerifiedAtCreation(t *testing.T) {
	svc, _ := anOwnedService(t)
	r, err := svc.ExportForTheOwnersDevice()
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByContentKeyAtCreation {
		t.Fatalf("the owner's copy was verified by %q", r.VerifiedBy)
	}
}

// An Identity Agent with no owner reopens its archive with its own key, as
// before, and says so.
func TestAnIdentityAgentWithNoOwnerVerifiesWithItsOwnKey(t *testing.T) {
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	cfg.SealToPublicKeysB64 = nil
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	r, err := svc.exportWithReason(testMnemonic, "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByThisDeviceKey || r.VerifiedAtCreation {
		t.Fatalf("verified by %q (at creation %v)", r.VerifiedBy, r.VerifiedAtCreation)
	}
}
