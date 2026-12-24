package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/backup"

	"github.com/go-chi/chi/v5"
)

// The backup keys a machine takes when it replaces a lost one are those the
// owner who asked signed for (replacementText), on the machine and on every
// owner's device.

// reachedThrough is machine's address through something that hands each
// request for a replacement on as change leaves it.
func reachedThrough(t *testing.T, machine string, change func(map[string]any)) string {
	t.Helper()
	to, err := url.Parse(machine)
	if err != nil {
		t.Fatal(err)
	}
	on := httputil.NewSingleHostReverseProxy(to)
	between := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/pairing/replace" {
			var b map[string]any
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				t.Error(err)
			}
			change(b)
			raw, _ := json.Marshal(b)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		}
		on.ServeHTTP(w, r)
	}))
	t.Cleanup(between.Close)
	return between.URL
}

func noReplacementStarted(t *testing.T, w *anOrganisation, what string) {
	t.Helper()
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	if c, _ := w.m.loadCeremony(); c != nil {
		t.Fatalf("%s started a ceremony: %+v", what, c)
	}
}

// Two owners, either of whom acts alone, each on a phone of their own. A
// request whose backup key, or whose owner bytes, are not the ones signed for
// starts nothing, and the same code then replaces the machine. The other
// owner agrees and signs alone, and the backups open for both owners.
func TestAReplacementTakesOnlyTheBackupKeysItsOwnerSignedFor(t *testing.T) {
	o := aFoundedOrganisation(t)
	org := o.servedOnItsSite(t)
	founders, foundersRoot := o.theFoundersBackupKey(t)
	pat := adoptingOwner(t)
	patsRoot, err := storedRootSeed(pat.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, patTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, org.URL, o.a.MachineAID, founderTok)
	patAID, _ := aPhoneRedeems(t, pat, org.URL, o.a.MachineAID, patTok)["owner_aid"].(string)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := aPhoneSigns(t, pat, org.URL, patTok, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	if code, out := aPhoneSigns(t, o.owner, org.URL, founderTok, 1); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature: %d %s", code, out)
	}

	w, _, claim := o.aWaitingMachine(t)
	aVolumeIsRemade(w.m.CoreServer)
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		w.m.mountSignerRoutes(r)
		w.m.mountOwnerCeremonyRoutes(r)
	})
	r.Get("/public/oobi/{aid}", w.m.handleOobiServe)
	site := httptest.NewServer(r)
	t.Cleanup(site.Close)

	other, othersPrivate := aBackupKeyFrom(t, "", 77)
	for what, change := range map[string]func(map[string]any){
		"another key":       func(b map[string]any) { b["backup_seal_public_keys_b64"] = []string{other.PublicKeyB64} },
		"other owner bytes": func(b map[string]any) { b["backup_seal_owner_bytes_b64"] = []string{other.OwnerBytesB64} },
		"a key beside theirs": func(b map[string]any) {
			b["backup_seal_public_keys_b64"] = []string{founders.PublicKeyB64, other.PublicKeyB64}
			b["backup_seal_owner_bytes_b64"] = []string{founders.OwnerBytesB64, other.OwnerBytesB64}
		},
	} {
		status, _, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, reachedThrough(t, w.m.srv.URL, change), claim)
		if status != http.StatusForbidden || !strings.Contains(body, codeRequestNotProven) {
			t.Fatalf("a request with %s than the owner signed for was answered %d %s", what, status, body)
		}
		noReplacementStarted(t, w, "a request with "+what)
	}

	status, c, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, w.m.srv.URL, claim)
	if status != http.StatusOK {
		t.Fatalf("the same code, with the request as signed, was answered %d %s", status, body)
	}
	patTok = tokenOf(t, c, patAID)
	aPhoneRedeems(t, pat, site.URL, o.a.MachineAID, patTok)
	w.m.completeCeremonyIfReady(w.ceremony(t))
	if code, out := aPhoneSignsAReplacement(t, pat, site.URL, patTok); code != http.StatusCreated {
		t.Fatalf("Pat's signature did not replace the machine: %d %s", code, out)
	}
	keys, ownerBytes, err := pat.ownerBackupSealPublicKeys(patAID)
	if err != nil {
		t.Fatal(err)
	}
	sealsTo(t, w.m.CoreServer, founders, &anOwnersBackupKey{OwnerAID: patAID, PublicKeyB64: keys[0], OwnerBytesB64: ownerBytes[0]})
	folder := sendsTo(t, w.m.CoreServer)
	if _, err := w.m.backupService().ExportWithReason("", "", "", nil, "daily_timer"); err != nil {
		t.Fatal(err)
	}
	archive := theNewestArchiveIn(t, folder)
	if !opensWithTheWordsOf(archive, foundersRoot) || !opensWithTheWordsOf(archive, patsRoot) {
		t.Error("an owner does not open the new machine's backup")
	}
	if _, _, err := backup.OpenArchive(archive, backup.OpenRequest{SealPrivateKey: othersPrivate}); err == nil {
		t.Error("a key no owner gave opens the new machine's backup")
	}
}

// An owner's device signs a replacement only where the backup keys in the
// terms are the ones the owner who asked signed for. Terms that give none come
// from a machine of an earlier version, which is the one to update.
func TestAnOwnersDeviceSignsAReplacementOnlyForTheBackupKeysAskedWith(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	status, c, body := o.askToReplace(t, w, offer, code, o.theFoundingOwnerClaims(t), nil)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	founder := tokenOf(t, c, o.a.OwnerAID)
	if _, ready := w.founderAccepts(t, founder); !ready {
		t.Fatal("the only owner accepted and the ceremony is not ready")
	}
	w.m.completeCeremonyIfReady(w.ceremony(t))
	raw, _ := w.pending(t, founder)
	_, terms := w.terms(t, founder)
	asked := terms["replacement"].(map[string]any)
	device := o.theFoundersDeviceIn(t, founder, c.ID)
	askWith := func(change func(map[string]any)) (int, string, string) {
		t.Helper()
		replacement := maps.Clone(asked)
		change(replacement)
		b, _ := json.Marshal(map[string]any{"invite_token": founder, "raw_b64": base64.StdEncoding.EncodeToString(raw),
			"threshold": 1, "machine_offer": offer, "replacement": replacement})
		rec := httptest.NewRecorder()
		device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", bytes.NewReader(b)))
		return rec.Code, rec.Header().Get("Refusal-Code"), rec.Body.String()
	}
	other, _ := aBackupKeyFrom(t, "", 77)
	for _, tc := range []struct {
		what, refusal string
		change        func(map[string]any)
	}{
		{"another key", codeMachineKeyNotProposed, func(r map[string]any) { r["backup_seal_public_keys_b64"] = []string{other.PublicKeyB64} }},
		{"other owner bytes", codeMachineKeyNotProposed, func(r map[string]any) { r["backup_seal_owner_bytes_b64"] = []string{other.OwnerBytesB64} }},
		{"no owner bytes", codeMachineKeyNotProposed, func(r map[string]any) { delete(r, "backup_seal_owner_bytes_b64") }},
		{"no keys", reasonUpdateNeeded, func(r map[string]any) {
			delete(r, "backup_seal_public_keys_b64")
			delete(r, "backup_seal_owner_bytes_b64")
		}},
	} {
		if code, refusal, out := askWith(tc.change); code != http.StatusConflict || refusal != tc.refusal {
			t.Errorf("terms with %s were answered %d %q %s", tc.what, code, refusal, out)
		}
	}
	if code, _, out := askWith(func(map[string]any) {}); code != http.StatusOK {
		t.Fatalf("the device would not sign on the terms as the owner asked: %d %s", code, out)
	}
}

// theEarlierText is what an owner's device of an earlier version signed.
func theEarlierText(r replacementSigned) []byte {
	return []byte(strings.Join([]string{"identity-agent/replace-a-machine/v2", r.ExchangeID, r.Challenge,
		r.Organisation, r.MachineKey, r.Ceremony, r.From, r.ExpiresAt}, "\n"))
}

// An earlier version's request is refused before anything is made, and the
// answer says which side to update. The machine's offer and code stand.
func TestAnEarlierVersionsRequestForAReplacementSaysWhatToUpdate(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	founder := o.theFoundingOwnerClaims(t)
	status, _, body := o.askToReplace(t, w, offer, code, founder, func(b map[string]any) {
		b["owner_signature"] = founder.sign(theEarlierText(replacementSigned{ExchangeID: offer.ExchangeID, Challenge: offer.Challenge,
			Organisation: o.a.MachineAID, MachineKey: offer.PublicKey, Ceremony: b["ceremony_id"].(string),
			From: b["from"].(string), ExpiresAt: b["expires_at"].(string)}))
	})
	if status != http.StatusBadRequest || !strings.Contains(body, reasonUpdateNeeded) || !strings.Contains(body, "on that device") {
		t.Fatalf("an earlier version's request was answered %d %s", status, body)
	}
	noReplacementStarted(t, w, "an earlier version's request")
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, nil); status != http.StatusOK {
		t.Fatalf("the same offer, asked by this version, was answered %d %s", status, body)
	}
}

// A waiting machine of an earlier version refuses this version's request, and
// the owner's device says that machine is the one to update. A machine of this
// version that refuses is passed on as it answered.
func TestAnOwnersDeviceSaysWhenTheWaitingMachineNeedsAnUpdate(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, _, claim := o.aWaitingMachine(t)
	earlier := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/pairing/replace" {
			writeError(rw, http.StatusForbidden, "This request does not prove who is making it", "the signature offered was not made over this exchange")
			return
		}
		w.m.srv.Config.Handler.ServeHTTP(rw, r)
	}))
	t.Cleanup(earlier.Close)
	if status, _, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, earlier.URL, claim); status != http.StatusConflict ||
		!strings.Contains(body, reasonUpdateNeeded) || !strings.Contains(body, "on that machine") {
		t.Fatalf("a machine of an earlier version: %d %s", status, body)
	}
}

// A replacement begun under the earlier text is over once the machine is
// updated: no signature is taken for it, and it stops neither a founding nor a
// new request.
func TestAReplacementBegunByAnEarlierVersionIsOver(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	founder := o.theFoundingOwnerClaims(t)
	status, c, body := o.askToReplace(t, w, offer, code, founder, nil)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	token := tokenOf(t, c, o.a.OwnerAID)
	w.founderAccepts(t, token)
	w.m.completeCeremonyIfReady(w.ceremony(t))
	held := w.ceremony(t)
	rp := held.Replacement
	rp.ClaimerSignature = founder.sign(theEarlierText(replacementSigned{ExchangeID: rp.ExchangeID, Challenge: rp.Challenge,
		Organisation: rp.Organisation, MachineKey: rp.Offer.PublicKey, Ceremony: held.ID, From: held.From, ExpiresAt: rp.ExpiresAt}))
	ceremonyMu.Lock()
	err := w.m.saveCeremony(held)
	ceremonyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if code, out := w.founderSigns(t, token, 0); code != http.StatusGone {
		t.Fatalf("a signature for it was answered %d %v", code, out)
	}
	if id, _ := w.m.DataStore.GetIdentity(); id != nil {
		t.Fatal("it was finished")
	}
	if w.m.refuseWhileReplacing(httptest.NewRecorder()) {
		t.Error("it still stops a founding")
	}
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, nil); status != http.StatusOK {
		t.Fatalf("a new request was answered %d %s", status, body)
	}
}

// A machine that stopped after the rotation was made and before it recorded a
// backup key finishes at its next start: with the asking owner's key where
// they signed for it, and without it where the request is of an earlier
// version. The key another owner gave when they accepted is taken in both.
func TestAStoppedReplacementTakesOnlyBackupKeysSignedFor(t *testing.T) {
	for name, earlier := range map[string]bool{"signed for": false, "under the earlier text": true} {
		t.Run(name, func(t *testing.T) {
			o := aTwoOfThreeOrganisation(t)
			asked, _ := aBackupKeyFrom(t, o.a.OwnerAID, 0x51)
			accepted, _ := aBackupKeyFrom(t, deviceC, 0x52)
			w, offer, code := o.aWaitingMachine(t)
			founder := o.theFoundingOwnerClaims(t)
			status, c, body := o.askToReplace(t, w, offer, code, founder, func(b map[string]any) {
				b["backup_seal_public_keys_b64"], b["backup_seal_owner_bytes_b64"] = []string{asked.PublicKeyB64}, []string{asked.OwnerBytesB64}
			})
			if status != http.StatusOK {
				t.Fatalf("the replacement did not start: %d %s", status, body)
			}
			token, theirs := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, deviceC)
			w.founderAccepts(t, token)
			w.personAccepts(t, deviceC, theirs)
			w.m.completeCeremonyIfReady(w.ceremony(t))
			w.personSigns(t, deviceC, theirs, 2)
			if code, out := w.founderSigns(t, token, 0); code != http.StatusCreated {
				t.Fatalf("the machine was not replaced: %d %v", code, out)
			}

			// As the machine's records are where it stopped in between.
			held := w.ceremony(t)
			held.Status, held.PendingSAID, held.backupsFollowed = ceremonySigning, held.RotationSAID, false
			held.backupKeys = []anOwnersBackupKey{*accepted}
			if rp := held.Replacement; earlier {
				rp.ClaimerSignature = founder.sign(theEarlierText(replacementSigned{ExchangeID: rp.ExchangeID, Challenge: rp.Challenge,
					Organisation: rp.Organisation, MachineKey: rp.Offer.PublicKey, Ceremony: held.ID, From: held.From, ExpiresAt: rp.ExpiresAt}))
			}
			if err := w.m.saveCeremony(held); err != nil {
				t.Fatal(err)
			}
			if err := w.m.backupService().ChangeConfig(func(cfg *backup.Config) error {
				cfg.SetSealRecipients(nil, nil)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(w.m.DataDir, ownersBackupKeysFile)); err != nil {
				t.Fatal(err)
			}

			w.m.finishGivingTheBackupsToTheOwners()
			if got := w.ceremony(t).Status; got != ceremonyApplied {
				t.Fatalf("the ceremony is %s", got)
			}
			if earlier {
				sealsTo(t, w.m.CoreServer, accepted)
			} else {
				sealsTo(t, w.m.CoreServer, asked, accepted)
			}
		})
	}
}
