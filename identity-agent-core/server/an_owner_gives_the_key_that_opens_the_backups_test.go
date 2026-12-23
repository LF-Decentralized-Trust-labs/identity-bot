package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/store"
	"identity-agent-core/volume"
	"identity-agent-core/witness"
)

// anOrganisationThatShowsCodes is a founded organisation served with its whole
// router, at an address it knows as its own.
type anOrganisationThatShowsCodes struct {
	*anOrganisation
	at string
}

func anOrganisationThatTakesBackupKeys(t *testing.T) *anOrganisationThatShowsCodes {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation is on this machine in the test
	o := &anOrganisationThatShowsCodes{anOrganisation: aFoundedOrganisation(t)}
	aVolumeIsRemade(o.m.CoreServer)
	o.at = servedWhole(t, o.m.CoreServer)
	return o
}

func servedWhole(t *testing.T, s *CoreServer) string {
	t.Helper()
	rebuildRouter(s)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.router.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	s.EndpointService.SetOverrideURL(srv.URL)
	return srv.URL
}

// asksForABackupKey has the organisation's own screen ask for a code.
func asksForABackupKey(t *testing.T, s *CoreServer) (pointer, session string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, local(http.MethodPost, "/api/owner-backup-keys/asks", ""))
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusCreated || out["pointer"] == "" || out["session"] == "" || out["state"] != "waiting" {
		t.Fatalf("no code to show: %d %s", w.Code, w.Body)
	}
	return out["pointer"], out["session"]
}

func howTheCodeStands(t *testing.T, s *CoreServer, session string) map[string]string {
	t.Helper()
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, local(http.MethodGet, "/api/owner-backup-keys/asks/"+session, ""))
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK {
		t.Fatalf("how the code stands: %d %s", w.Code, w.Body)
	}
	return out
}

// thePhoneScans is a front end that scans pointer: it has it read, and where
// the action asks for no approval goes straight on. The organisation is a
// contact its person recorded, so that the phone may call an address on this
// computer.
func thePhoneScans(t *testing.T, phone *CoreServer, pointer string) (int, string) {
	t.Helper()
	at, _, _ := strings.Cut(pointer, "/i/")
	if err := phone.DataStore.SaveContact(store.ContactRecord{AID: "the organisation", OobiURL: at, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	phone.mountScanRoutes(r)
	post := func(path string, body map[string]any) (int, string) {
		js, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(js)))
		return w.Code, w.Body.String()
	}
	code, raw := post("/api/scan/decode", map[string]any{"url": pointer})
	if code != http.StatusOK {
		return code, raw
	}
	var pv GenericPreview
	if err := json.Unmarshal([]byte(raw), &pv); err != nil {
		t.Fatal(err)
	}
	if pv.Action != "give_backup_key" || !pv.NoApproval {
		t.Fatalf("the phone would ask its person to approve a public key: %s", raw)
	}
	return post("/api/scan/execute", map[string]any{"url": pointer, "approved": true, "ask_digest": pv.AskDigest})
}

// thePhonesBackupKey is the key phone makes for the owner identity aid, and
// the root its words make.
func thePhonesBackupKey(t *testing.T, phone *CoreServer, aid string) (*anOwnersBackupKey, []byte) {
	t.Helper()
	keys, ownerBytes, err := phone.ownerBackupSealPublicKeys(aid)
	if err != nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(phone.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return &anOwnersBackupKey{OwnerAID: aid, PublicKeyB64: keys[0], OwnerBytesB64: ownerBytes[0]}, root
}

// bringInAPhone brings the person whose phone is phone in through both phones'
// real acts, on a machine that records no key from them: one from before every
// owner gave a key.
func (o *anOrganisationThatShowsCodes) bringInAPhone(t *testing.T, phone *CoreServer) (aid string) {
	t.Helper()
	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, tok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, o.at, o.a.MachineAID, founderTok)
	aid, _ = aPhoneRedeems(t, phone, o.at, o.a.MachineAID, tok)["owner_aid"].(string)
	c = o.ceremony(t)
	c.backupKeys = slices.DeleteFunc(c.backupKeys, func(k anOwnersBackupKey) bool { return k.OwnerAID == aid })
	if err := o.m.saveCeremony(c); err != nil {
		t.Fatal(err)
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := aPhoneSigns(t, phone, o.at, tok, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	if code, out := aPhoneSigns(t, o.owner, o.at, founderTok, 1); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature: %d %s", code, out)
	}
	o.founderNext++
	o.itsWitnessesHoldItsLog(t)
	return aid
}

// itsWitnessesHoldItsLog waits until a phone can read the organisation's
// newest event from its witnesses.
func (o *anOrganisationThatShowsCodes) itsWitnessesHoldItsLog(t *testing.T) {
	t.Helper()
	afterAPass(t, "the witness holds the organisation's log", func() bool {
		o.m.witnessOwnLog()
		_, err := o.owner.theOrganisationAsItsWitnessesHoldIt(o.a.MachineAID, o.at+"/public/oobi/"+o.a.MachineAID)
		return err == nil
	})
}

func (o *anOrganisationThatShowsCodes) status(t *testing.T) OwnersBackupKeysStatus {
	t.Helper()
	w := httptest.NewRecorder()
	o.m.router.ServeHTTP(w, local(http.MethodGet, "/api/owners/", ""))
	var out struct {
		Keys *OwnersBackupKeysStatus `json:"backup_keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Keys == nil {
		t.Fatalf("whom the backups are sealed to is not said: %d %s", w.Code, w.Body)
	}
	return *out.Keys
}

func (o *anOrganisationThatShowsCodes) aBackupNow(t *testing.T) []byte {
	t.Helper()
	res, err := o.m.backupService().ExportWithReason("", "", "", nil, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// An owner brought in on a machine that recorded no key from them cannot open
// its backups. They scan the code it shows, and from then on what is on their
// phone does, with no ceremony and with nobody else taking part.
func TestAnOwnerWithNoKeyScansACodeAndOpensTheBackups(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	madeFor := aVolumeIsRemade(o.m.CoreServer)
	sendsTo(t, o.m.CoreServer)
	founders, foundersRoot := o.theFoundersBackupKey(t)
	pat := adoptingOwner(t)
	patAID := o.bringInAPhone(t, pat)
	pats, patsRoot := thePhonesBackupKey(t, pat, patAID)
	sealsTo(t, o.m.CoreServer, founders)
	if st := o.status(t); !slices.Equal(st.WithoutAKey, []string{patAID}) || st.SealedToAFormerOwner != "" {
		t.Fatalf("who cannot open the backups is not said: %+v", st)
	}
	if opensWithTheWordsOf(o.aBackupNow(t), patsRoot) {
		t.Fatal("Pat opens the backups already, so this shows nothing")
	}

	pointer, session := asksForABackupKey(t, o.m.CoreServer)
	if st := howTheCodeStands(t, o.m.CoreServer, session); st["state"] != "waiting" {
		t.Fatalf("a code nobody has scanned: %v", st)
	}
	code, out := thePhoneScans(t, pat, pointer)
	if code != http.StatusOK || !strings.Contains(out, `"recorded":true`) {
		t.Fatalf("the phone did not give its key: %d %s", code, out)
	}

	sealsTo(t, o.m.CoreServer, founders, pats)
	if st := howTheCodeStands(t, o.m.CoreServer, session); st["state"] != "recorded" || st["owner_aid"] != patAID {
		t.Fatalf("the screen is not told whose key was recorded: %v", st)
	}
	if st := o.status(t); len(st.WithoutAKey) != 0 {
		t.Fatalf("an owner is still said to have no key: %+v", st)
	}
	archive := o.aBackupNow(t)
	if !opensWithTheWordsOf(archive, patsRoot) || !opensWithTheWordsOf(archive, foundersRoot) {
		t.Fatal("a backup made after does not open for both owners")
	}
	afterAPass(t, "the volume's recovery slot is made for both owners", func() bool {
		return slices.Equal(madeFor(), []string{volume.OwnerArg(founders.PublicKeyB64, founders.OwnerBytesB64),
			volume.OwnerArg(pats.PublicKeyB64, pats.OwnerBytesB64)})
	})
	// Kept where a restart finds it.
	if raw, err := os.ReadFile(filepath.Join(o.m.DataDir, ownersBackupKeysFile)); err != nil || !bytes.Contains(raw, []byte(pats.PublicKeyB64)) {
		t.Fatalf("whose key it is was not written down: %v", err)
	}
	// The code is spent.
	if code, out := thePhoneScans(t, o.owner, pointer); code == http.StatusOK {
		t.Fatalf("a second owner answered the same code: %s", out)
	}
}

// Somebody whose phone is no owner's sends nothing.
func TestAPhoneThatIsNoOwnersGivesNoKey(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, _ := o.theFoundersBackupKey(t)
	o.itsWitnessesHoldItsLog(t)
	pointer, session := asksForABackupKey(t, o.m.CoreServer)
	code, out := thePhoneScans(t, adoptingOwner(t), pointer)
	if code == http.StatusOK || !strings.Contains(out, errBackupKeyNotOwner.Error()) {
		t.Fatalf("%d %s", code, out)
	}
	sealsTo(t, o.m.CoreServer, founders)
	if st := howTheCodeStands(t, o.m.CoreServer, session); st["state"] != "waiting" {
		t.Fatalf("it used the code up: %v", st)
	}
}

// Showing a code, and reading how it stands, are the owner's.
func TestOnlyTheOwnerHasACodeShown(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	_, session := asksForABackupKey(t, o.m.CoreServer)
	for _, what := range []struct{ method, path string }{
		{http.MethodPost, "/api/owner-backup-keys/asks"}, {http.MethodGet, "/api/owner-backup-keys/asks/" + session}} {
		req := httptest.NewRequest(what.method, what.path, nil)
		req.RemoteAddr = "203.0.113.9:4444"
		w := httptest.NewRecorder()
		o.m.router.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
			t.Errorf("%s %s answers anybody: %d %s", what.method, what.path, w.Code, w.Body)
		}
	}
}

// ── what the organisation refuses ──────────────────────────────────────────

// theOpenAsk is the digest of an Ask just made, whatever shows it.
func (o *anOrganisationThatShowsCodes) theOpenAsk(t *testing.T) string {
	t.Helper()
	_, session := asksForABackupKey(t, o.m.CoreServer)
	raw, ok := o.m.backupKeyAskBytes(session)
	if !ok {
		t.Fatal("the Ask is not served")
	}
	return askDigest(raw)
}

// aStatement is what gives as the owner aid's key, answering ask, at the
// organisation's newest event.
func (o *anOrganisationThatShowsCodes) aStatement(t *testing.T, aid, ask string, gives *anOwnersBackupKey) aBackupKeyStatement {
	t.Helper()
	_, newest, err := o.m.theKeyLogKeptHere(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	return aBackupKeyStatement{Organisation: o.a.MachineAID, PriorSAID: newest.SAID, PriorSN: newest.SN, OwnerAID: aid,
		PublicKeyB64: gives.PublicKeyB64, OwnerBytesB64: gives.OwnerBytesB64, Ask: ask}
}

// theFoundersKeyInForce signs for the founding owner now.
func (o *anOrganisationThatShowsCodes) theFoundersKeyInForce(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	key, _, _, _ := o.theFoundersKeys(t, o.founderNext-1)
	return key
}

func signedStatement(t *testing.T, st aBackupKeyStatement, key ed25519.PrivateKey) aBackupKeyGiven {
	t.Helper()
	text, err := st.text()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(text), key.Seed())
	if err != nil {
		t.Fatal(err)
	}
	return aBackupKeyGiven{Statement: string(text), Signature: sig}
}

// posts sends given to the organisation's real route from outside.
func (o *anOrganisationThatShowsCodes) posts(t *testing.T, given aBackupKeyGiven) (status int, code string, receipt aBackupKeyReceipt) {
	t.Helper()
	js, _ := json.Marshal(given)
	req := httptest.NewRequest(http.MethodPost, "/api/owner-backup-keys", bytes.NewReader(js))
	req.RemoteAddr = "203.0.113.9:4444"
	w := httptest.NewRecorder()
	o.m.router.ServeHTTP(w, req)
	var refused struct{ Code string }
	_ = json.Unmarshal(w.Body.Bytes(), &refused)
	_ = json.Unmarshal(w.Body.Bytes(), &receipt)
	return w.Code, refused.Code, receipt
}

// Each thing the organisation checks is refused alone, through the real
// route, and changes nothing.
func TestAStatementThatDoesNotHoldChangesNothing(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	o.aPerson(deviceC, 20)
	theirs, _ := aBackupKeyFrom(t, deviceC, 41)
	o.gives = map[string]*anOwnersBackupKey{deviceC: theirs}
	o.bringIn(t, deviceC, 1)
	founders, _ := o.theFoundersBackupKey(t)
	another, _ := aBackupKeyFrom(t, "", 42)
	sealsTo(t, o.m.CoreServer, founders, theirs)
	founder, c := o.a.OwnerAID, o.people[deviceC][o.next[deviceC]-1].priv()
	mine := o.theFoundersKeyInForce(t)
	digest := iacrypto.Blake3QB64Must

	for _, tc := range []struct {
		name string
		make func(ask string) aBackupKeyGiven
		code string
	}{
		{"another owner's identifier, signed by an owner", func(ask string) aBackupKeyGiven {
			return signedStatement(t, o.aStatement(t, founder, ask, another), c)
		}, backupKeyRefusedBadSignature},
		{"an owner's identifier, signed by a stranger", func(ask string) aBackupKeyGiven {
			return signedStatement(t, o.aStatement(t, founder, ask, another), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)))
		}, backupKeyRefusedBadSignature},
		{"signed with the machine's own key", func(ask string) aBackupKeyGiven {
			seed, err := o.m.identitySigningSeed()
			if err != nil {
				t.Fatal(err)
			}
			return signedStatement(t, o.aStatement(t, founder, ask, another), ed25519.NewKeyFromSeed(seed))
		}, backupKeyRefusedBadSignature},
		{"signed with an owner's key from before", func(ask string) aBackupKeyGiven {
			key, _, _, _ := o.theFoundersKeys(t, 0)
			return signedStatement(t, o.aStatement(t, founder, ask, another), key)
		}, backupKeyRefusedBadSignature},
		{"an identifier the log does not name", func(ask string) aBackupKeyGiven {
			return signedStatement(t, o.aStatement(t, digest([]byte("nobody")), ask, another), mine)
		}, backupKeyRefusedNotAnOwner},
		{"for another organisation", func(ask string) aBackupKeyGiven {
			st := o.aStatement(t, founder, ask, another)
			st.Organisation = digest([]byte("another organisation"))
			return signedStatement(t, st, mine)
		}, backupKeyRefusedOtherOrg},
		{"at an earlier event of the log", func(ask string) aBackupKeyGiven {
			st := o.aStatement(t, founder, ask, another)
			st.PriorSAID, st.PriorSN = o.a.MachineAID, 0
			return signedStatement(t, st, mine)
		}, backupKeyRefusedLogDiffers},
		{"the newest event's number with another's digest", func(ask string) aBackupKeyGiven {
			st := o.aStatement(t, founder, ask, another)
			st.PriorSAID = o.a.MachineAID
			return signedStatement(t, st, mine)
		}, backupKeyRefusedLogDiffers},
		{"the newest event's digest with another's number", func(ask string) aBackupKeyGiven {
			st := o.aStatement(t, founder, ask, another)
			st.PriorSN++
			return signedStatement(t, st, mine)
		}, backupKeyRefusedLogDiffers},
		{"an Ask never made", func(string) aBackupKeyGiven {
			return signedStatement(t, o.aStatement(t, founder, digest([]byte("no Ask")), another), mine)
		}, backupKeyRefusedAskNotOpen},
		{"another owner's backup key", func(ask string) aBackupKeyGiven {
			return signedStatement(t, o.aStatement(t, founder, ask, theirs), mine)
		}, backupKeyRefusedKey},
		{"a key no backup can be sealed to", func(ask string) aBackupKeyGiven {
			zero := &anOwnersBackupKey{PublicKeyB64: backup.EncodeB64(make([]byte, 32)), OwnerBytesB64: another.OwnerBytesB64}
			return signedStatement(t, o.aStatement(t, founder, ask, zero), mine)
		}, backupKeyRefusedMalformed},
		{"a field added", func(ask string) aBackupKeyGiven {
			given := signedStatement(t, o.aStatement(t, founder, ask, another), mine)
			given.Statement = strings.Replace(given.Statement, "{", `{"a":"b",`, 1)
			given.Signature, _ = login.SignString(given.Statement, mine.Seed())
			return given
		}, backupKeyRefusedMalformed},
		{"no signature", func(ask string) aBackupKeyGiven {
			given := signedStatement(t, o.aStatement(t, founder, ask, another), mine)
			given.Signature = ""
			return given
		}, backupKeyRefusedBadSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ask := o.theOpenAsk(t)
			if status, code, _ := o.posts(t, tc.make(ask)); status < 400 || code != tc.code {
				t.Errorf("answered %d %q, want a refusal %q", status, code, tc.code)
			}
			sealsTo(t, o.m.CoreServer, founders, theirs)
			// The code still takes the owner's own statement: a wrong one
			// does not use it up.
			if a := o.m.backupKeyAsks().find(func(a *aBackupKeyAsk) bool { return a.digest == ask }); a == nil || a.answered != "" {
				t.Error("a refused statement used the code up")
			}
		})
	}
	// The same statement, right in everything, is taken: nothing above was
	// refused for another reason.
	given := signedStatement(t, o.aStatement(t, founder, o.theOpenAsk(t), another), mine)
	if status, code, _ := o.posts(t, given); status != http.StatusOK {
		t.Fatalf("the founding owner's own statement: %d %s", status, code)
	}
	another.OwnerAID = founder
	sealsTo(t, o.m.CoreServer, another, theirs)
}

// An owner whose answer was lost has the same receipt for the same statement.
// Nothing else is taken on a used code, and no receipt says a key is recorded
// that is not.
func TestOneCodeTakesOneStatement(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	k1, _ := aBackupKeyFrom(t, o.a.OwnerAID, 43)
	k2, _ := aBackupKeyFrom(t, o.a.OwnerAID, 44)
	key := o.theFoundersKeyInForce(t)
	ask := o.theOpenAsk(t)
	first := signedStatement(t, o.aStatement(t, o.a.OwnerAID, ask, k1), key)
	status, code, receipt := o.posts(t, first)
	if status != http.StatusOK || receipt.Receipt == "" {
		t.Fatalf("%d %s", status, code)
	}
	if status, _, again := o.posts(t, first); status != http.StatusOK || again != receipt {
		t.Fatalf("the same statement again: %d %+v, first %+v", status, again, receipt)
	}
	if _, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, ask, k2), key)); code != backupKeyRefusedAskAnswered {
		t.Fatalf("another statement on a used code: %q", code)
	}
	sealsTo(t, o.m.CoreServer, k1)
	// A new code replaces the key, after which the first receipt is not given again.
	if status, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), k2), key)); status != http.StatusOK {
		t.Fatalf("a new code: %d %s", status, code)
	}
	sealsTo(t, o.m.CoreServer, k2)
	if status, code, _ := o.posts(t, first); status == http.StatusOK || code != backupKeyRefusedAskAnswered {
		t.Fatalf("a receipt for a key that is no longer recorded: %d %q", status, code)
	}
	sealsTo(t, o.m.CoreServer, k2)
}

// A code that has run out takes nothing, and neither does one from before the
// machine restarted.
func TestACodeEnds(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, _ := o.theFoundersBackupKey(t)
	k, _ := aBackupKeyFrom(t, o.a.OwnerAID, 45)
	_, session := asksForABackupKey(t, o.m.CoreServer)
	raw, _ := o.m.backupKeyAskBytes(session)
	given := signedStatement(t, o.aStatement(t, o.a.OwnerAID, askDigest(raw), k), o.theFoundersKeyInForce(t))
	q := o.m.backupKeyAsks()
	q.asks[0].expires = time.Now().Add(-time.Second)
	if _, code, _ := o.posts(t, given); code != backupKeyRefusedAskNotOpen {
		t.Errorf("an expired code: %q", code)
	}
	if st := howTheCodeStands(t, o.m.CoreServer, session); st["state"] != "expired" {
		t.Errorf("it is not said to have ended: %v", st)
	}
	q.asks = nil // as after a restart
	if _, code, _ := o.posts(t, given); code != backupKeyRefusedAskNotOpen {
		t.Errorf("a code from before the restart: %q", code)
	}
	sealsTo(t, o.m.CoreServer, founders)
}

func TestTheCodesKeptAreBounded(t *testing.T) {
	q, now := &theBackupKeyAsks{}, time.Now()
	for i := range maxBackupKeyAsks + 5 {
		q.keep(&aBackupKeyAsk{token: string(rune('a' + i)), expires: now.Add(backupKeyAskWindow)}, now)
	}
	if len(q.asks) != maxBackupKeyAsks || q.asks[0].token != string(rune('a'+5)) {
		t.Fatalf("%d kept, the oldest %q", len(q.asks), q.asks[0].token)
	}
	q.keep(&aBackupKeyAsk{token: "later"}, now.Add(3*backupKeyAskWindow))
	if len(q.asks) != 1 {
		t.Fatalf("%d kept long after they ended", len(q.asks))
	}
}

// ── what the device refuses ────────────────────────────────────────────────

// answeredBy moves the organisation to an address that answers the key with
// what answers says, and everything else as the organisation does.
func (o *anOrganisationThatShowsCodes) answeredBy(t *testing.T, answers http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/owner-backup-keys" {
			answers(w, r)
			return
		}
		o.m.router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	o.at = srv.URL
	o.m.EndpointService.SetOverrideURL(srv.URL)
}

// The phone says the key is recorded only on the organisation's own signature
// over this very statement.
func TestThePhoneBelievesOnlyTheReceiptForItsStatement(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	o.itsWitnessesHoldItsLog(t)
	k, _ := aBackupKeyFrom(t, o.a.OwnerAID, 46)
	_, _, earlier := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), k), o.theFoundersKeyInForce(t)))
	if earlier.Receipt == "" {
		t.Fatal("no earlier receipt")
	}
	says := func(status int, body any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
		}
	}
	forged := func(w http.ResponseWriter, r *http.Request) {
		var given aBackupKeyGiven
		_ = json.NewDecoder(r.Body).Decode(&given)
		text, _ := backupKeyReceiptText(o.a.MachineAID, given.Statement)
		sig, _ := login.SignString(string(text), bytes.Repeat([]byte{9}, 32))
		_ = json.NewEncoder(w).Encode(aBackupKeyReceipt{Receipt: string(text), Signature: sig})
	}
	for _, tc := range []struct {
		name    string
		answers http.HandlerFunc
		want    error
	}{
		{"an earlier receipt", says(200, earlier), errBackupKeyUnsaid},
		{"signed by another key", forged, errBackupKeyUnsaid},
		{"no receipt", says(200, map[string]bool{"ok": true}), errBackupKeyUnsaid},
		{"not recorded", says(503, map[string]string{"code": backupKeyRefusedNotRecorded}), errBackupKeyUnsaid},
		{"the log moved", says(409, map[string]string{"code": backupKeyRefusedLogDiffers}), errBackupKeyTryAgain},
		{"a machine with no such route", says(404, map[string]string{"error": "no"}), errBackupKeyTooOld},
		{"an older machine's gate", says(401, map[string]string{"error": "owner only"}), errBackupKeyTooOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o.answeredBy(t, tc.answers)
			pointer, _ := asksForABackupKey(t, o.m.CoreServer)
			if code, out := thePhoneScans(t, o.owner, pointer); code == http.StatusOK || !strings.Contains(out, tc.want.Error()) {
				t.Fatalf("%d %s\nwant: %v", code, out, tc.want)
			}
		})
	}
}

// Where the organisation's machine has moved on and its witnesses have not
// heard, the phone signs nothing.
func TestThePhoneSignsNothingUntilTheWitnessesHoldTheNewestLog(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	o.itsWitnessesHoldItsLog(t)
	served := o.m.kelToPresent(o.a.MachineAID)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	o.itsWitnessesHoldItsLog(t)
	// The machine now serves the log it had before, which names an owner less.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/public/oobi/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"kel": served})
			return
		}
		o.m.router.ServeHTTP(w, r)
	}))
	defer srv.Close()
	_, err := o.owner.theOrganisationAsItsWitnessesHoldIt(o.a.MachineAID, srv.URL+"/public/oobi/"+o.a.MachineAID)
	if !errors.Is(err, errBackupKeyTryAgain) {
		t.Fatalf("an older log than the witnesses': %v", err)
	}
}

// anInventedOrganisation is served at an address of its own. Its inception is
// real's, with another machine key and no witness: it names real's owner and
// that owner's key, which anybody can read from real's log.
func anInventedOrganisation(t *testing.T, real *anOrganisationThatShowsCodes) (pointer string, sent *aBackupKeyGiven) {
	t.Helper()
	events, err := real.m.DataStore.GetEvents(real.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	text := events[0].EventJSON
	var was struct {
		V, D string
		K, B []string
	}
	if err := json.Unmarshal([]byte(text), &was); err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{99}, 32)
	key := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	blank := strings.Repeat("#", len(was.D))
	swap := func(old, new string) {
		if !strings.Contains(text, old) {
			t.Fatalf("the inception does not hold %s", old)
		}
		text = strings.ReplaceAll(text, old, new)
	}
	swap(was.K[0], key)
	swap(`"bt":"1","b":["`+was.B[0]+`"]`, `"bt":"0","b":[]`)
	swap(was.D, blank)
	swap(was.V, fmt.Sprintf("KERI10JSON%06x_", len(text)))
	aid := iacrypto.Blake3QB64Must([]byte(text))
	swap(blank, aid)
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(text)), keri.SamePlace(0))
	if err != nil {
		t.Fatal(err)
	}
	kel := []any{map[string]any{"event_json": text, "raw_bytes_b64": base64.StdEncoding.EncodeToString([]byte(text)),
		"cesr_signature": sig, "event_type": "icp", "public_key": key, "sequence_number": 0}}
	var ask []byte
	sent = &aBackupKeyGiven{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/i/"):
			_, _ = w.Write(ask)
		case r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(sent)
			text, _ := backupKeyReceiptText(aid, sent.Statement)
			signed, _ := login.SignString(string(text), seed)
			_ = json.NewEncoder(w).Encode(aBackupKeyReceipt{Receipt: string(text), Signature: signed})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"aid": aid, "public_key": key, "kel": kel})
		}
	}))
	t.Cleanup(srv.Close)
	oobi, now := srv.URL+"/public/oobi/"+aid, time.Now().UTC()
	unsigned, _ := json.Marshal(aBackupKeyAskPayload{V: "ASK1", T: ActionGiveBackupKey, Agent: aid, AgentOOBI: oobi, SignerOOBI: oobi,
		Nonce: "n", Dt: now.Format(time.RFC3339), Expiry: now.Add(time.Minute).Format(time.RFC3339), SessionToken: "tok"})
	if ask, err = signAsk(unsigned, seed); err != nil {
		t.Fatal(err)
	}
	return srv.URL + "/i/tok", sent
}

// Anybody can write a log that names an owner of another organisation. The
// phone sends such an organisation nothing, whether its owner founded the real
// one or was brought in to it.
func TestThePhoneGivesNothingToAnOrganisationItsOwnerNeverAgreedToOwn(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	pointer, sent := anInventedOrganisation(t, o)
	refused := func(who string) {
		t.Helper()
		code, out := thePhoneScans(t, o.owner, pointer)
		if code == http.StatusOK || !strings.Contains(out, errBackupKeyNeverAgreed.Error()) {
			t.Errorf("%s: %d %s", who, code, out)
		}
		if sent.Statement != "" {
			t.Errorf("%s: the phone sent %s", who, sent.Statement)
		}
	}
	refused("a founding owner")
	// With no anchor recorded, as for an owner brought in, only a signature
	// of theirs in the log says so, and this log has none.
	if _, err := o.owner.DataStore.(*store.SQLiteStore).DB().Exec(`UPDATE machine_owner_identities SET anchored_m = ''`); err != nil {
		t.Fatal(err)
	}
	refused("an owner with no anchor")
}

// Nor does one that names a brought-in owner first with a key of the
// attacker's own, which signs that rotation, and then with the owner's real
// key, read from the real organisation's public log. Its witness holds it all.
func TestThePhoneGivesNothingWhereAnotherKeySignedForItsOwner(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	pat := adoptingOwner(t)
	patAID := o.bringInAPhone(t, pat)
	kel, _, err := o.m.theKeyLogKeptHere(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	named, err := drivers.OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	var patKey string
	for _, n := range named {
		if n.AID == patAID {
			patKey = n.Key
		}
	}
	priv := func(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
	pub := func(b byte) string { return iacrypto.VerkeyQB64(priv(b).Public().(ed25519.PublicKey)) }
	dig := func(b byte) string {
		d, err := iacrypto.NextKeyDigest(pub(b))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	wit := witness.BootstrapPool()[0]
	blank := strings.Repeat("#", 44)
	finish := func(text string) (string, string) {
		text = strings.Replace(text, "KERI10JSON000000_", fmt.Sprintf("KERI10JSON%06x_", len(text)), 1)
		d := iacrypto.Blake3QB64Must([]byte(text))
		return strings.ReplaceAll(text, blank, d), d
	}
	seal := `"a":[{"i":"` + patAID + `","s":"0","d":"` + patAID + `"}]}`
	icp, aid := finish(`{"v":"KERI10JSON000000_","t":"icp","d":"` + blank + `","i":"` + blank + `","s":"0","kt":"1","k":["` + pub(101) + `","` + pub(102) +
		`"],"nt":"1","n":["` + dig(103) + `","` + dig(104) + `"],"bt":"1","b":["` + wit.WitnessKey + `"],"c":[],` + seal)
	rot := func(sn, prior, k0, k1, n0, n1 string) (string, string) {
		return finish(`{"v":"KERI10JSON000000_","t":"rot","d":"` + blank + `","i":"` + aid + `","s":"` + sn + `","p":"` + prior + `","kt":"1","k":["` + k0 + `","` + k1 +
			`"],"nt":"1","n":["` + n0 + `","` + n1 + `"],"bt":"1","br":[],"ba":[],` + seal)
	}
	r1, d1 := rot("1", aid, pub(103), pub(104), dig(105), dig(106))
	r2, _ := rot("2", d1, pub(105), patKey, dig(107), dig(108))
	rec := func(text, ilk string, sn int, signers ...byte) map[string]any {
		var sigs []string
		for i, b := range signers {
			s, err := keri.EncodeIndexedSignature(ed25519.Sign(priv(b), []byte(text)), keri.SamePlace(i))
			if err != nil {
				t.Fatal(err)
			}
			sigs = append(sigs, s)
		}
		return map[string]any{"event_json": text, "raw_bytes_b64": base64.StdEncoding.EncodeToString([]byte(text)), "cesr_signature": sigs[0],
			"cesr_signatures": sigs, "event_type": ilk, "sequence_number": sn}
	}
	log := []any{rec(icp, "icp", 0, 101), rec(r1, "rot", 1, 103, 104), rec(r2, "rot", 2, 105)}
	for _, r := range log {
		e := r.(map[string]any)
		body, _ := json.Marshal(map[string]any{"aid": aid, "event_b64": e["raw_bytes_b64"], "cesr_signatures": e["cesr_signatures"]})
		resp, err := http.Post(wit.URL+"/witness/event", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the witness did not take the invented log, so this shows nothing: %d", resp.StatusCode)
		}
	}
	inForce := bytes.Repeat([]byte{105}, 32)
	var ask []byte
	var got aBackupKeyGiven
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/i/"):
			_, _ = w.Write(ask)
		case r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&got)
			text, _ := backupKeyReceiptText(aid, got.Statement)
			s, _ := login.SignString(string(text), inForce)
			_ = json.NewEncoder(w).Encode(aBackupKeyReceipt{Receipt: string(text), Signature: s})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"aid": aid, "public_key": pub(105), "kel": log})
		}
	}))
	defer srv.Close()
	oobi, now := srv.URL+"/public/oobi/"+aid, time.Now().UTC()
	un, _ := json.Marshal(aBackupKeyAskPayload{V: "ASK1", T: ActionGiveBackupKey, Agent: aid, AgentOOBI: oobi, SignerOOBI: oobi, Nonce: "n",
		Dt: now.Format(time.RFC3339), Expiry: now.Add(5 * time.Minute).Format(time.RFC3339), SessionToken: "tok"})
	if ask, err = signAsk(un, inForce); err != nil {
		t.Fatal(err)
	}
	code, out := thePhoneScans(t, pat, srv.URL+"/i/tok")
	if code == http.StatusOK || !strings.Contains(out, errBackupKeyNeverAgreed.Error()) {
		t.Errorf("%d %s", code, out)
	}
	if got.Statement != "" {
		t.Errorf("the phone sent %s", got.Statement)
	}
}

// The phone sends nothing for an Ask that is not the organisation's own: each
// thing it checks is wrong here alone.
func TestThePhoneAnswersOnlyTheOrganisationsOwnAsk(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	inForce, err := o.m.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	o.answeredBy(t, func(w http.ResponseWriter, r *http.Request) {
		sent++
		o.m.router.ServeHTTP(w, r)
	})
	o.itsWitnessesHoldItsLog(t)
	pointer, session := asksForABackupKey(t, o.m.CoreServer)
	raw, _ := o.m.backupKeyAskBytes(session)
	base, _, _ := strings.Cut(pointer, "/i/")
	answers := func(ask []byte, base, token string) error {
		t.Helper()
		_, err := giveBackupKeyAsk{}.Execute(o.owner, AskContext{AskBytes: ask, Base: base, Token: token}, ScanDecision{Approved: true})
		return err
	}
	changed := func(seed []byte, change func(*aBackupKeyAskPayload)) []byte {
		t.Helper()
		var a aBackupKeyAskPayload
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		a.Sig = ""
		change(&a)
		unsigned, _ := json.Marshal(a)
		ask, err := signAsk(unsigned, seed)
		if err != nil {
			t.Fatal(err)
		}
		return ask
	}
	for _, tc := range []struct {
		name, base, token string
		ask               []byte
		says              string
	}{
		{"signed with a key the log does not put in force", base, session,
			changed(bytes.Repeat([]byte{9}, 32), func(*aBackupKeyAskPayload) {}), "not signed with the organisation's key in force"},
		{"naming another signer", base, session,
			changed(inForce, func(a *aBackupKeyAskPayload) { a.SignerOOBI = base + "/public/oobi/" + o.a.OwnerAID }),
			"not signed by the organisation it names"},
		{"served from another address", "https://elsewhere.example", session, raw, "not served by the organisation it names"},
		{"for another session than the code's", base, "another", raw, "names another session"},
	} {
		if err := answers(tc.ask, tc.base, tc.token); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if sent != 0 {
		t.Errorf("the phone sent %d statements", sent)
	}
	// The Ask as it was made is answered: nothing above was refused for
	// another reason.
	if err := answers(raw, base, session); err != nil || sent != 1 {
		t.Fatalf("the organisation's own Ask: %v, %d sent", err, sent)
	}
}

// A log served as the organisation's that is another's is not read as its.
func TestThePhoneReadsNoLogThatIsNotTheOrganisations(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	pointer, _ := anInventedOrganisation(t, o)
	at, _, _ := strings.Cut(pointer, "/i/")
	_, err := o.owner.theOrganisationAsItsWitnessesHoldIt(o.a.MachineAID, at+"/public/oobi/"+o.a.MachineAID)
	if err == nil || !strings.Contains(err.Error(), "does not check out") {
		t.Fatalf("another log served as the organisation's: %v", err)
	}
}

// ── a former owner's key ───────────────────────────────────────────────────

// hasRecorded makes these keys the ones recorded, whatever the log says: what a restore
// from an older archive leaves.
func (o *anOrganisationThatShowsCodes) hasRecorded(t *testing.T, keys ...*anOwnersBackupKey) {
	t.Helper()
	var all []anOwnersBackupKey
	for _, k := range keys {
		all = append(all, *k)
	}
	recorded, err := o.m.theOwnersBackupKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := o.m.sealTheBackupsTo(all, recorded); err != nil {
		t.Fatal(err)
	}
}

func TestAFormerOwnersKeyGoesAtTheNextStart(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, _ := o.theFoundersBackupKey(t)
	former, _ := aBackupKeyFrom(t, deviceA, 51)
	unknown, _ := aBackupKeyFrom(t, "", 52)
	o.hasRecorded(t, founders, former, unknown)
	if st := o.status(t); st.SealedToAFormerOwner != SealedToAFormerOwnerSays {
		t.Fatalf("status says nothing of the former owner: %+v", st)
	}
	o.m.finishGivingTheBackupsToTheOwners()
	sealsTo(t, o.m.CoreServer, founders)
	if st := o.status(t); st.SealedToAFormerOwner != "" {
		t.Fatalf("%+v", st)
	}
}

// With no owner's own key, the former owner's stays, so that a backup is still
// written, and it goes in the same write as the first owner's comes.
func TestAFormerOwnersKeyGoesOnceAnOwnerGivesTheirs(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, foundersRoot := o.theFoundersBackupKey(t)
	former, _ := aBackupKeyFrom(t, deviceA, 53)
	o.hasRecorded(t, former)
	o.m.finishGivingTheBackupsToTheOwners()
	sealsTo(t, o.m.CoreServer, former)
	if st := o.status(t); st.SealedToAFormerOwner == "" || !slices.Equal(st.WithoutAKey, []string{o.a.OwnerAID}) {
		t.Fatalf("%+v", st)
	}
	o.itsWitnessesHoldItsLog(t)
	pointer, _ := asksForABackupKey(t, o.m.CoreServer)
	if code, out := thePhoneScans(t, o.owner, pointer); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	sealsTo(t, o.m.CoreServer, founders)
	sendsTo(t, o.m.CoreServer)
	if !opensWithTheWordsOf(o.aBackupNow(t), foundersRoot) {
		t.Fatal("the owner who gave their key does not open the backup made after")
	}
}

func TestWhichKeysStayForTheOwnersNow(t *testing.T) {
	key := func(aid, k string) anOwnersBackupKey { return anOwnersBackupKey{OwnerAID: aid, PublicKeyB64: k} }
	a, b, former, unknown := key("A", "a"), key("B", "b"), key("F", "f"), key("", "u")
	for _, tc := range []struct {
		name       string
		keys, want []anOwnersBackupKey
	}{
		{"nobody named has one: all stay", []anOwnersBackupKey{former, unknown}, []anOwnersBackupKey{former, unknown}},
		{"one has: the former goes, the unknown stays", []anOwnersBackupKey{a, former, unknown}, []anOwnersBackupKey{a, unknown}},
		{"both have: the unknown goes too", []anOwnersBackupKey{a, unknown, b}, []anOwnersBackupKey{a, b}},
		{"nothing to drop", []anOwnersBackupKey{a, b}, []anOwnersBackupKey{a, b}},
	} {
		if got := theKeysOfOwnersNow(tc.keys, []string{"A", "B"}); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
	if got := theKeysOfOwnersNow([]anOwnersBackupKey{former}, nil); len(got) != 1 {
		t.Error("a machine whose log names no owner lost its key")
	}
}

// A restore one owner makes alone, with no ceremony, from an archive made while
// somebody since removed was an owner: their key gets no way into the new
// machine's volume, and nothing made there is sealed to it.
func TestARestoreFromAnOlderArchiveDropsAFormerOwnersKey(t *testing.T) {
	source, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	sealed, err := source.sealedOwnerAuthority()
	if err != nil {
		t.Fatal(err)
	}
	owners, _ := thePhonesBackupKey(t, owner, sealed.AID)
	former, _ := aBackupKeyFrom(t, deviceA, 54)
	if err := source.sealTheBackupsTo([]anOwnersBackupKey{*owners, *former}, []anOwnersBackupKey{*owners}); err != nil {
		t.Fatal(err)
	}
	archive := aScheduledArchive(t, source, ownerSeed)
	sealsTo(t, source, owners, former)

	fresh := aFreshMachine(t)
	var wayIn []string
	fresh.volumeRecovery = func(to []string) error { wayIn = to; return nil }
	fresh.volumeRecoveryAgain = func([]string) error { return nil }
	restoredByItsOwnerOnto(t, source, m, owner, ownerSeed, archive, fresh)
	sealsTo(t, fresh, owners)
	if !slices.Equal(wayIn, []string{volume.OwnerArg(owners.PublicKeyB64, owners.OwnerBytesB64)}) {
		t.Fatalf("the new machine's volume opens for %v", wayIn)
	}
}

// An owner who has a key recorded takes no other key for theirs, one nobody is
// recorded for included: they could then drop it.
func TestAnOwnerWithAKeyClaimsNoOther(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	o.aPerson(deviceC, 20)
	theirs, _ := aBackupKeyFrom(t, deviceC, 41)
	o.gives = map[string]*anOwnersBackupKey{deviceC: theirs}
	o.bringIn(t, deviceC, 1)
	founders, _ := o.theFoundersBackupKey(t)
	if err := o.m.recordWhoseBackupKeysTheyAre([]anOwnersBackupKey{*theirs}); err != nil {
		t.Fatal(err)
	}
	unknown := *founders
	unknown.OwnerAID = ""
	sealsTo(t, o.m.CoreServer, &unknown, theirs)
	c := o.people[deviceC][o.next[deviceC]-1].priv()
	if _, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, deviceC, o.theOpenAsk(t), founders), c)); code != backupKeyRefusedKey {
		t.Fatalf("C took the founding owner's key: %q", code)
	}
	if status, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), founders), o.theFoundersKeyInForce(t))); status != http.StatusOK {
		t.Fatalf("the founding owner could not say it is theirs: %d %s", status, code)
	}
	sealsTo(t, o.m.CoreServer, founders, theirs)
}

// A key given while a ceremony is open is the one its rotation leaves in use,
// not the one its owner gave when they accepted it.
func TestAKeyGivenDuringACeremonyOutlivesIt(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	old, _ := aBackupKeyFrom(t, o.a.OwnerAID, 55)
	later, _ := aBackupKeyFrom(t, o.a.OwnerAID, 56)
	theirs, _ := aBackupKeyFrom(t, deviceC, 57)
	o.aPerson(deviceC, 20)
	o.gives = map[string]*anOwnersBackupKey{o.a.OwnerAID: old, deviceC: theirs}
	code, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatal(body)
	}
	founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
	o.founderAccepts(t, founder)
	if status, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), later), o.theFoundersKeyInForce(t))); status != http.StatusOK {
		t.Fatalf("%d %s", status, code)
	}
	sealsTo(t, o.m.CoreServer, later)
	o.personAccepts(t, deviceC, them)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.personSigns(t, deviceC, them, -1); code != http.StatusAccepted {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	sealsTo(t, o.m.CoreServer, later, theirs)
}

// Whose the keys are is written before the keys, those in use until then
// included: where the second write fails, the machine still knows whose the
// ones in use are, and does not say the new one was given.
func TestAMachineStoppedBetweenTheTwoWritesKnowsWhoseItsKeysAre(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, _ := o.theFoundersBackupKey(t)
	theirs, _ := aBackupKeyFrom(t, deviceC, 58)
	o.hasRecorded(t, founders, theirs)
	recorded, err := o.m.theOwnersBackupKeys()
	if err != nil {
		t.Fatal(err)
	}
	// The configuration refuses this key, so the second write is not made.
	refused := anOwnersBackupKey{OwnerAID: o.a.OwnerAID, PublicKeyB64: "not a key"}
	if err := o.m.sealTheBackupsTo([]anOwnersBackupKey{refused}, recorded); err == nil {
		t.Fatal("the second write was made, so this shows nothing")
	}
	raw, err := os.ReadFile(filepath.Join(o.m.DataDir, ownersBackupKeysFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{refused.PublicKeyB64, founders.PublicKeyB64, theirs.PublicKeyB64} {
		if !bytes.Contains(raw, []byte(k)) {
			t.Errorf("whose %s is was not written first", k)
		}
	}
	sealsTo(t, o.m.CoreServer, founders, theirs)
}

// A machine that cannot sign its receipt records nothing.
func TestAMachineThatCannotSignAReceiptRecordsNothing(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	founders, _ := o.theFoundersBackupKey(t)
	later, _ := aBackupKeyFrom(t, o.a.OwnerAID, 59)
	given := signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), later), o.theFoundersKeyInForce(t))
	id, err := o.m.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := o.m.DataStore.SetNoLongerListed(id.AID, id.AID); err != nil {
		t.Fatal(err)
	}
	if seed, err := o.m.identitySigningSeed(); err == nil {
		clear(seed)
		t.Fatal("the machine still signs, so this shows nothing")
	}
	if status, code, _ := o.posts(t, given); status != http.StatusServiceUnavailable || code != backupKeyRefusedNotRecorded {
		t.Errorf("%d %q", status, code)
	}
	sealsTo(t, o.m.CoreServer, founders)
}

// What the last ceremony left to record is recorded first, so it is not
// written over the key given here. Where it cannot be, nothing is taken.
func TestAKeyIsTakenOnlyOnceTheLastCeremonysAreRecorded(t *testing.T) {
	o := anOrganisationThatTakesBackupKeys(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	theirs, _ := aBackupKeyFrom(t, deviceC, 60)
	founders, _ := aBackupKeyFrom(t, o.a.OwnerAID, 61)
	before, err := o.m.theOwnersBackupKeys()
	if err != nil {
		t.Fatal(err)
	}
	leaves := func(k anOwnersBackupKey) {
		t.Helper()
		c := o.ceremony(t)
		c.backupKeys, c.backupsFollowed = []anOwnersBackupKey{k}, false
		if err := o.m.saveCeremony(c); err != nil {
			t.Fatal(err)
		}
	}
	gives := func() (int, string) {
		t.Helper()
		status, code, _ := o.posts(t, signedStatement(t, o.aStatement(t, o.a.OwnerAID, o.theOpenAsk(t), founders), o.theFoundersKeyInForce(t)))
		return status, code
	}
	leaves(anOwnersBackupKey{OwnerAID: deviceC, PublicKeyB64: "not a key"})
	if status, code := gives(); status != http.StatusServiceUnavailable || code != backupKeyRefusedNotRecorded {
		t.Fatalf("the ceremony's keys cannot be recorded: %d %q", status, code)
	}
	sealsTo(t, o.m.CoreServer, &before[0])
	leaves(*theirs)
	if status, code := gives(); status != http.StatusOK {
		t.Fatalf("%d %q", status, code)
	}
	sealsTo(t, o.m.CoreServer, founders, theirs)
}
