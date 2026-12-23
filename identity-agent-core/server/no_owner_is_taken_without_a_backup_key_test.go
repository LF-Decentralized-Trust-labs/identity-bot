package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// givesABackupKey is a with a backup key and its owner bytes, a pair of its
// own for each identity, as every honest device sends.
func givesABackupKey(t *testing.T, a SignerAcceptance) SignerAcceptance {
	t.Helper()
	own := sha256.Sum256([]byte("a backup key for " + a.PairwiseAID))
	_, pub, err := backup.DeriveSealKeypair(bytes.Repeat(own[:], 2))
	if err != nil {
		t.Fatal(err)
	}
	a.BackupSealPublicKeyB64, a.BackupSealOwnerBytesB64 = backup.EncodeB64(pub), backup.EncodeB64(own[:])
	return a
}

// withoutABackupKey is a proven founding redeem of token by id that gives none.
func withoutABackupKey(t *testing.T, s *CoreServer, token string, id aPairwiseIdentity) SignerAcceptance {
	t.Helper()
	a := aProvenFoundingAcceptance(t, s, token, id)
	a.BackupSealPublicKeyB64, a.BackupSealOwnerBytesB64 = "", ""
	return resigned(t, a, id)
}

// refusedForNoBackupKey fails unless a redeem was refused in words the person
// can act on, and nothing was changed by it.
func refusedForNoBackupKey(t *testing.T, s *CoreServer, token string, status int, said string) {
	t.Helper()
	if status != http.StatusBadRequest || strings.TrimSpace(said) != errNoBackupKeyGiven.Error() {
		t.Fatalf("a redeem with no backup key was answered %d %s", status, said)
	}
	nothingWasSealed(t, s)
	if n := len(s.assetHandler.Store.ListEmployees()); n != 0 {
		t.Fatalf("a refused redeem wrote %d roster rows", n)
	}
	if inv, ok := s.assetHandler.Store.GetEmployeeInvite(token); !ok || inv.UseCount != 0 {
		t.Fatalf("a refused redeem used the invite: %+v", inv)
	}
	if cfg, err := s.backupService().LoadConfig(); err != nil || len(cfg.SealToPublicKeysB64) != 0 {
		t.Fatalf("a refused redeem recorded a key: %v %v", cfg, err)
	}
}

// opensTheBackupsOf fails unless s seals its backups to the key a gives.
func opensTheBackupsOf(t *testing.T, s *CoreServer, a SignerAcceptance) {
	t.Helper()
	cfg, err := s.backupService().LoadConfig()
	if err != nil || !slices.Equal(cfg.SealToPublicKeysB64, []string{a.BackupSealPublicKeyB64}) ||
		!slices.Equal(cfg.SealToOwnerBytesB64, []string{a.BackupSealOwnerBytesB64}) {
		t.Fatalf("the backups are sealed to %+v (%v), not to the key the owner gave", cfg, err)
	}
}

// An organisation is founded only by an owner who gives a backup key. Without
// one the redeem is refused before anything is made or used up, and the same
// person founds it with the same code once their device sends one.
func TestAnOrganisationIsNotFoundedWithoutABackupKey(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 91)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")

	rec := redeemAt(t, r, "tok", foundingBody(withoutABackupKey(t, s, "tok", founder)))
	refusedForNoBackupKey(t, s, "tok", rec.Code, rec.Body.String())
	// Owner bytes alone are no key.
	bytesAlone := aProvenFoundingAcceptance(t, s, "tok", founder)
	bytesAlone.BackupSealPublicKeyB64 = ""
	rec = redeemAt(t, r, "tok", foundingBody(resigned(t, bytesAlone, founder)))
	refusedForNoBackupKey(t, s, "tok", rec.Code, rec.Body.String())
	// Nor can a key alone be used.
	keyAlone := aProvenFoundingAcceptance(t, s, "tok", founder)
	keyAlone.BackupSealOwnerBytesB64 = ""
	rec = redeemAt(t, r, "tok", foundingBody(resigned(t, keyAlone, founder)))
	refusedForNoBackupKey(t, s, "tok", rec.Code, rec.Body.String())

	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusOK {
		t.Fatalf("the same code with a backup key was answered %d %s", rec.Code, rec.Body)
	}
	opensTheBackupsOf(t, s, a)
}

// A route another project mounts reaches the same check, since it is made
// where the invite is spent.
func TestAnotherRosterTakesNoOwnerWithoutABackupKey(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 92)
	s, _ := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	_, err := s.AcceptFoundingSigner(withoutABackupKey(t, s, "tok", founder))
	if err == nil {
		t.Fatal("an owner was taken without a backup key")
	}
	refusedForNoBackupKey(t, s, "tok", StatusOfARefusedRedeem(err), err.Error())
}

// The first owner of an organisation that exists, and a person brought in by an
// ownership ceremony, give a backup key as a founder does.
func TestNobodyJoinsAsAnOwnerWithoutABackupKey(t *testing.T) {
	t.Run("the first owner", func(t *testing.T) {
		owner := aPairwiseIdentityFrom(t, 33)
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		good := redeemBody(t, "tok-a", owner, owner.seed)
		rec := redeemAt(t, r, "tok-a", withNoBackupKey(t, good, owner))
		refusedForNoBackupKey(t, s, "tok-a", rec.Code, rec.Body.String())
		if rec := redeemAt(t, r, "tok-a", good); rec.Code != http.StatusOK {
			t.Fatalf("the same code with a backup key was answered %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("a person brought in", func(t *testing.T) {
		person := aPairwiseIdentityFrom(t, 34)
		s, r := anOrganisationAnchoring(t, "EFOUNDER", "tok-a")
		ceremonyMu.Lock()
		err := s.saveCeremony(collecting("Sam"))
		ceremonyMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		accepted := func() bool {
			ceremonyMu.Lock()
			defer ceremonyMu.Unlock()
			c, err := s.loadCeremony()
			if err != nil {
				t.Fatal(err)
			}
			return c.Invited[0].Accepted()
		}
		good := redeemBody(t, "tok-a", person, person.seed)
		rec := redeemAt(t, r, "tok-a", withNoBackupKey(t, good, person))
		refusedForNoBackupKey(t, s, "tok-a", rec.Code, rec.Body.String())
		if accepted() {
			t.Fatal("a refused redeem was recorded as an acceptance")
		}
		if rec := redeemAt(t, r, "tok-a", good); rec.Code != http.StatusOK || !accepted() {
			t.Fatalf("the same code with a backup key was answered %d %s", rec.Code, rec.Body)
		}
	})
}

// withNoBackupKey is the redeem body with its backup key and owner bytes taken
// out, signed again by id and by the owner key, so nothing else is wrong.
func withNoBackupKey(t *testing.T, body map[string]interface{}, id aPairwiseIdentity) map[string]interface{} {
	t.Helper()
	str := func(k string) string { v, _ := body[k].(string); return v }
	text := SignerRedeemSigningInput(SignerAcceptance{InviteToken: "tok-a", PairwiseAID: id.aid, PublicKey: id.key,
		OwnerKeys: testOwnerKeys(), Name: str("name"), VouchSig: str("vouch_sig"), VouchPayload: str("vouch_payload")})
	out := map[string]interface{}{}
	for k, v := range body {
		out[k] = v
	}
	delete(out, "backup_seal_public_key_b64")
	delete(out, "backup_seal_owner_bytes_b64")
	for field, seed := range map[string][]byte{"owner_signature": id.seed, "owner_key_signature": redeemOwnerKeySeed()} {
		sig, err := login.SignString(string(text), seed)
		if err != nil {
			t.Fatal(err)
		}
		out[field] = sig
	}
	return out
}

// theBackupKeysCannotBeRecorded puts a folder where s keeps its backup
// settings, so recording a key fails until the answer is called.
func theBackupKeysCannotBeRecorded(t *testing.T, s *CoreServer) (untilNow func()) {
	t.Helper()
	at := filepath.Join(s.DataDir, "backup_config.json")
	if err := os.MkdirAll(filepath.Join(at, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		for _, p := range []string{filepath.Join(at, "in the way"), at} {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A founding whose backup key could not be kept is not answered as done. The
// founder asks again with the same code, and it is kept then.
func TestAFoundersBackupKeyThatWasNotKeptIsKeptWhenTheyAskAgain(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 93)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	works := theBackupKeysCannotBeRecorded(t, s)
	for range 2 {
		if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusInternalServerError ||
			strings.Contains(rec.Body.String(), "backup_config") {
			t.Fatalf("a founding with no backup key kept was answered %d %s", rec.Code, rec.Body)
		}
	}
	works()
	// Asking again without a key is refused, though the owner is sealed.
	if rec := redeemAt(t, r, "tok", foundingBody(withoutABackupKey(t, s, "tok", founder))); rec.Code != http.StatusBadRequest {
		t.Fatalf("the founder asking again with no backup key was answered %d %s", rec.Code, rec.Body)
	}
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusOK {
		t.Fatalf("the founder asking again was answered %d %s", rec.Code, rec.Body)
	}
	opensTheBackupsOf(t, s, a)
	if _, ok := s.assetHandler.Store.GetEmployee(founder.aid); !ok {
		t.Fatal("the founder is not on the roster")
	}

	// Once one is kept, asking again changes nothing.
	other := a
	other.PairwiseAID = "another"
	other = givesABackupKey(t, other)
	other.PairwiseAID = a.PairwiseAID
	if rec := redeemAt(t, r, "tok", foundingBody(resigned(t, other, founder))); rec.Code != http.StatusOK {
		t.Fatalf("the founder asking once more was answered %d %s", rec.Code, rec.Body)
	}
	opensTheBackupsOf(t, s, a)
}

// The founder's key log, which their name is checked against, is asked for by
// the try that keeps the backup key, as it is where the first try does.
func TestAFoundersKeyLogIsAskedForByTheTryThatKeepsTheBackupKey(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	founder := aWitnessedIdentityFrom(t, 97)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	var asked atomic.Int32
	theirs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer theirs.Close()
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	a.OOBI = theirs.URL + "/public/oobi/" + founder.aid
	a = resigned(t, a, founder)
	works := theBackupKeysCannotBeRecorded(t, s)
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusInternalServerError || asked.Load() != 0 {
		t.Fatalf("a founding with no backup key kept was answered %d %s", rec.Code, rec.Body)
	}
	works()
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusOK || asked.Load() == 0 {
		t.Fatalf("answered %d, and the founder's key log was asked for %d times", rec.Code, asked.Load())
	}
}

// The first owner of an organisation that exists is taken though their key
// cannot be kept: a second try would be refused, and leave them on no roster.
func TestAFirstOwnerIsTakenThoughTheirBackupKeyCannotBeKept(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 33)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
	theBackupKeysCannotBeRecorded(t, s)
	if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed)); rec.Code != http.StatusOK {
		t.Fatalf("answered %d %s", rec.Code, rec.Body)
	}
	if _, ok := s.assetHandler.Store.GetEmployee(owner.aid); !ok {
		t.Fatal("the owner is on no roster")
	}
}

// Where no key is kept, only the founder's own proven redeem gives one.
func TestOnlyTheFounderGivesTheBackupKeyThatWasNotKept(t *testing.T) {
	founder, stranger := aWitnessedIdentityFrom(t, 94), aWitnessedIdentityFrom(t, 95)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	works := theBackupKeysCannotBeRecorded(t, s)
	redeemAt(t, r, "tok", foundingBody(a))
	works()
	theirs := aProvenFoundingAcceptance(t, s, "tok", stranger)
	if rec := redeemAt(t, r, "tok", foundingBody(theirs)); rec.Code != http.StatusConflict {
		t.Fatalf("a stranger was answered %d %s", rec.Code, rec.Body)
	}
	// The founder's redeem with the stranger's key put in it.
	changed := a
	changed.BackupSealPublicKeyB64, changed.BackupSealOwnerBytesB64 = theirs.BackupSealPublicKeyB64, theirs.BackupSealOwnerBytesB64
	if rec := redeemAt(t, r, "tok", foundingBody(changed)); rec.Code != http.StatusForbidden {
		t.Fatalf("a redeem changed on the way was answered %d %s", rec.Code, rec.Body)
	}
	if cfg, err := s.backupService().LoadConfig(); err != nil || len(cfg.SealToPublicKeysB64) != 0 {
		t.Fatalf("a key that is not the founder's was kept: %+v %v", cfg, err)
	}
}

// A machine is not founded without a backup key, whichever identity it would
// answer to. The owner's device is told that it is the one to update, and the
// same offer founds the machine once a key is sent.
func TestAMachineIsNotFoundedWithoutABackupKey(t *testing.T) {
	for name, separate := range map[string]bool{"the claimer owns it": false, "a separate owner": true} {
		t.Run(name, func(t *testing.T) {
			m, owner, c := aClaimToRefuse(t, separate)
			without := c
			if c.req.FoundedOwner != nil {
				fo := *c.req.FoundedOwner
				without.req.FoundedOwner = &fo
			}
			without.req.BackupSealPublicKeysB64, without.req.BackupSealOwnerBytesB64 = nil, nil
			without = without.resigned(t, owner)
			refusedNothingPrepared(t, m, without, http.StatusBadRequest, errNoBackupKeyGiven.Error())

			attempt := without.attempt
			attempt.PrepareRequest = mustJSON(t, without.req)
			attempt.Offer = string(mustJSON(t, without.offer))
			var refused *errRefuse
			if err := owner.sendPrepareAndCheck(&attempt, attemptParams{}, m.srv.Client()); !errors.As(err, &refused) ||
				refused.reason != reasonUpdateNeeded {
				t.Fatalf("the owner's device was not told that it is the one to update: %v", err)
			}

			code, got, body := c.prepare(t, m)
			if code != http.StatusOK {
				t.Fatalf("the same offer with a backup key was answered %d %s", code, body)
			}
			if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
				t.Fatalf("the founding was answered %d %s", status, body)
			}
		})
	}
}

// More keys than a restore tries are refused while the owner is there to be
// told, not found out once the machine is founded.
func TestAMachineIsNotFoundedWithMoreBackupKeysThanARestoreTries(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	c.req.BackupSealPublicKeysB64, c.req.BackupSealOwnerBytesB64 = nil, nil
	for i := range backup.MaxSealedSlots + 1 {
		k, _ := aBackupKeyFrom(t, "", byte(1+i))
		c.req.BackupSealPublicKeysB64 = append(c.req.BackupSealPublicKeysB64, k.PublicKeyB64)
		c.req.BackupSealOwnerBytesB64 = append(c.req.BackupSealOwnerBytesB64, k.OwnerBytesB64)
	}
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusBadRequest, "backup keys given")
}

// A founding whose backup keys could not be recorded stands and is not
// finished: the commit sent again records them.
func TestACommitIsFinishedOnlyOnceTheBackupKeysAreRecorded(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	_, got, body := c.prepare(t, m)
	if got.Prepared == "" {
		t.Fatal(body)
	}
	works := theBackupKeysCannotBeRecorded(t, m.CoreServer)
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusInternalServerError ||
		!strings.Contains(body, "backup keys could not be recorded") || strings.Contains(body, "backup_config") {
		t.Fatalf("a commit with no backup key recorded was answered %d %s", status, body)
	}
	if ex, err := m.DataStore.FoundingExchange(c.offer.ExchangeID); err != nil || ex.State != store.ExchangeCommitting {
		t.Fatalf("the founding is not waiting to be finished: %+v %v", ex, err)
	}
	// What does not need the keys was done.
	if logs, err := m.DataStore.FoundingOwnerLogs(); err != nil || len(logs) != 1 {
		t.Fatalf("the owner's log is not kept while the keys wait: %d %v", len(logs), err)
	}
	works()
	code, answer := post(t, m, "/api/pairing/complete", mustJSON(t, commitFoundingRequest{
		ExchangeID: c.offer.ExchangeID, OwnerKEL: owner.kelToPresent(c.attempt.OwnerAID)}))
	if code != http.StatusOK {
		t.Fatalf("the commit sent again was answered %d %s", code, answer)
	}
	if cfg, err := m.backupService().LoadConfig(); err != nil || !slices.Equal(cfg.SealToPublicKeysB64, c.req.BackupSealPublicKeysB64) {
		t.Fatalf("the backups are sealed to %+v (%v)", cfg, err)
	}
}

// A try that recorded the key and stopped before recording whose it is has not
// recorded it: the next does both, and reports it, so that what follows a
// recorded key is done.
func TestABackupKeyRecordedByHalfIsRecordedAgain(t *testing.T) {
	s, _ := aBareDesk(t, "")
	k, _ := aBackupKeyFrom(t, "EOWNER", 7)
	keys, ownerBytes := []string{k.PublicKeyB64}, []string{k.OwnerBytesB64}
	whose := filepath.Join(s.DataDir, ownersBackupKeysFile)
	if err := os.MkdirAll(filepath.Join(whose, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if recorded, err := s.recordAnOwnersBackupKeysWhereNoneAre(k.OwnerAID, keys, ownerBytes); err == nil || recorded {
		t.Fatalf("a key was recorded with nothing saying whose it is: %v %v", recorded, err)
	}
	for _, p := range []string{filepath.Join(whose, "in the way"), whose} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []bool{true, false} {
		if recorded, err := s.recordAnOwnersBackupKeysWhereNoneAre(k.OwnerAID, keys, ownerBytes); err != nil || recorded != want {
			t.Fatalf("recorded %v, not %v: %v", recorded, want, err)
		}
		sealsTo(t, s, k)
	}
}

// A founding finished late leaves the keys an ownership ceremony recorded in
// the meantime.
func TestACommitFinishedLateKeepsTheOwnersKeysRecordedSince(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	_, got, _ := c.prepare(t, m)
	works := theBackupKeysCannotBeRecorded(t, m.CoreServer)
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusInternalServerError {
		t.Fatalf("a commit with no backup key recorded was answered %d %s", status, body)
	}
	works()
	founders := anOwnersBackupKey{OwnerAID: c.attempt.OwnerAID, PublicKeyB64: c.req.BackupSealPublicKeysB64[0],
		OwnerBytesB64: c.req.BackupSealOwnerBytesB64[0]}
	second, _ := aBackupKeyFrom(t, "ESECOND", 9)
	ceremonyMu.Lock()
	m.theBackupsFollowTheOwners(&OwnerCeremony{ID: "c", Status: ceremonyApplied,
		Invited:    []CeremonyInvitee{{OwnerAID: founders.OwnerAID}, {OwnerAID: second.OwnerAID}},
		backupKeys: []anOwnersBackupKey{founders, *second}})
	ceremonyMu.Unlock()
	sealsTo(t, m.CoreServer, &founders, second)

	foundingMu.Lock()
	m.takeUpTheKeptExchange()
	foundingMu.Unlock()
	sealsTo(t, m.CoreServer, &founders, second)
	if ex, err := m.DataStore.FoundingExchange(c.offer.ExchangeID); err == nil && ex.State == store.ExchangeCommitting {
		t.Fatal("the founding is still not finished")
	}
}

// A waiting machine takes a lost one's place only for an owner who gives a
// backup key, and no ceremony starts otherwise.
func TestAMachineIsNotReplacedWithoutABackupKey(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	founder := o.theFoundingOwnerClaims(t)
	status, _, body := o.askToReplace(t, w, offer, code, founder, func(b map[string]any) {
		delete(b, "backup_seal_public_keys_b64")
		delete(b, "backup_seal_owner_bytes_b64")
	})
	if status != http.StatusBadRequest || !strings.Contains(body, errNoBackupKeyGiven.Error()) || !strings.Contains(body, reasonUpdateNeeded) {
		t.Fatalf("a replacement with no backup key was answered %d %s", status, body)
	}
	ceremonyMu.Lock()
	c, _ := w.m.loadCeremony()
	ceremonyMu.Unlock()
	if c != nil {
		t.Fatalf("a refused request started a ceremony: %+v", c)
	}
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, nil); status != http.StatusOK {
		t.Fatalf("the same offer with a backup key was answered %d %s", status, body)
	}
}

// What the person sees when their device sends no backup key: the
// organisation's own words, saying which device to update and that the code is
// good.
func TestAPersonWhoseDeviceGivesNoBackupKeyIsToldWhatToDo(t *testing.T) {
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	link, token := desk.mintsAFoundingInvite(t)
	founder := aWitnessedIdentityFrom(t, 96)
	a := aProvenFoundingAcceptance(t, desk.CoreServer, token, founder)
	a.BackupSealPublicKeyB64, a.BackupSealOwnerBytesB64 = "", ""
	_, err := phone.sendSignerRedeem(AskContext{Base: desk.srv.URL}, a, founder.kel,
		func(text string) (string, error) { return login.SignString(text, founder.seed) }, nil)
	if err == nil || err.Error() != "the organization declined: "+errNoBackupKeyGiven.Error() {
		t.Fatalf("the person is told: %v", err)
	}
	nothingWasSealed(t, desk.CoreServer)
	// The same code founds it from a device that sends one.
	scansAndAgrees(t, phone, link)
	if cfg, err := desk.backupService().LoadConfig(); err != nil || len(cfg.SealToPublicKeysB64) != 1 {
		t.Fatalf("the founder's backup key is not recorded: %+v %v", cfg, err)
	}
}
