package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// whatTheDeviceApproved is the record an owner's device keeps of a restore
// it approved: the one it kept, or, where the test handed the approval to the
// machine itself, the same public values read from the machine.
func (w *aCheckWorld) whatTheDeviceApproved(t *testing.T, id string) *store.RestoreApproval {
	t.Helper()
	if kept, err := w.owner.DataStore.RestoreApprovalOf(id); err == nil {
		return kept
	}
	seed, err := w.fresh.restoreStatusKey(id)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return &store.RestoreApproval{ExchangeID: id, IdentityAID: w.aid, OwnerAID: w.ownerAID, MachineURL: w.freshSrv.URL,
		BackupSigningKey: base64.StdEncoding.EncodeToString(pub)}
}

// theOwnerRotatesTheOldMachine rotates the identity on the machine the
// archive was made on through the owners' ceremony, the owner's key signing
// with the machine's new one (ADR-087 Amendment 6, rule 9).
func (w *aCheckWorld) theOwnerRotatesTheOldMachine(t *testing.T) {
	t.Helper()
	theOwnerRotatesTheMachine(t, w.founded, w.owner)
}

// restoredByItsOwner restores the archive onto the fresh machine by its
// owner's approval through the real routes, the owner's device signing the
// recovery rotation, and fails unless the restore goes live. It answers the
// restore's exchange.
func (w *aCheckWorld) restoredByItsOwner(t *testing.T) string {
	t.Helper()
	id := w.aRestoreAwaitingItsOwner(t)
	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatalf("the owner's device did not sign the restore's rotation: %v", err)
	}
	if state, code := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, code)
	}
	return id
}

// aRestoreAwaitingItsOwner approves a restore that goes live by handing the
// machine the approval, so the owner's device does not follow it by itself,
// and waits until the machine holds its recovery rotation for the owner.
func (w *aCheckWorld) aRestoreAwaitingItsOwner(t *testing.T) string {
	t.Helper()
	if w.founded != nil {
		w.founded.srv.Close() // the old machine is lost
	}
	if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	id, body := w.lookedAndSigned(t)
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("approve: %d %v", st, out)
	}
	eventually(t, "the machine holds the recovery rotation for its owner", func() bool {
		state, _ := w.status(t, id)
		return state == restoreStateAwaitingOwners
	})
	return id
}

// heldRotation is the recovery rotation the machine holds, as its route
// answers it.
func (w *aCheckWorld) heldRotation(t *testing.T, id string) []byte {
	t.Helper()
	st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("GET", "/api/restore/exchanges/"+id+"/rotation?nonce=n1", nil))
	if st != http.StatusOK {
		t.Fatalf("the held rotation: %d %v", st, out)
	}
	var fields map[string]string
	_ = json.Unmarshal([]byte(out["answer"].(string)), &fields)
	if fields["role"] != restoreRoleRotation || fields["exchange_id"] != id || fields["nonce"] != "n1" {
		t.Fatalf("the answer is not about this question: %v", fields)
	}
	raw, err := base64.StdEncoding.DecodeString(fields["event_b64"])
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (w *aCheckWorld) sendsARotationSignature(t *testing.T, id, sig string) (int, map[string]any) {
	t.Helper()
	return callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/exchanges/"+id+"/rotation-signature",
		strings.NewReader(jsonOf(map[string]string{"signature": sig}))))
}

// A restore by approval of an organisation does not finish by the machine's
// signature: the machine makes the recovery rotation from the keys the
// approval names, signs it, and holds it, and the restore goes live only once
// the owner's device has checked that rotation and signed it. Until then the
// identity's log on the machine ends where the owner approved.
func TestARestoreWaitsForItsOwnerAndGoesLiveOnceTheOwnerSigns(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)

	before, _ := w.machine.DataStore.GetEvents(w.aid)
	held, _ := w.fresh.DataStore.GetEvents(w.aid)
	if len(held) != len(before) {
		t.Fatalf("the machine recorded %d events before its owner signed, want the %d restored", len(held), len(before))
	}
	ev, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil || ev.Ilk != "rot" || ev.Identifier != w.aid || len(ev.Keys) != 2 {
		t.Fatalf("the held event is not the recovery rotation: %+v %v", ev, err)
	}
	// It stays held, however long the witnesses are asked.
	time.Sleep(4 * restoreWitnessRetry)
	if state, code := w.status(t, id); state != restoreStateAwaitingOwners || code != "" {
		t.Fatalf("the restore is %s (%s) with no owner signature", state, code)
	}

	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatalf("the owner's device did not sign the rotation: %v", err)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	rotatedOnceByTheRestore(t, w.machine, w.fresh)
	if st, _ := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("GET", "/api/restore/exchanges/"+id+"/rotation?nonce=n2", nil)); st != http.StatusNotFound {
		t.Fatalf("a live restore still answers a held rotation: %d", st)
	}
}

// Anybody can reach the route that takes the owner's signature, and only the
// owner's key makes one it records: a signature by another key, by the right
// place or the machine's, changes nothing, and the restore still waits for
// its owner.
func TestASignatureThatIsNotTheOwnersRecordsNothing(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	raw := w.heldRotation(t, id)

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, place := range map[string]keri.SignaturePlace{
		"another key, at the owner's place":   {Index: 1, Ondex: 0},
		"another key, at the machine's place": {Index: 0, CurrentOnly: true},
	} {
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(other, raw), place)
		if err != nil {
			t.Fatal(err)
		}
		if st, out := w.sendsARotationSignature(t, id, sig); st != http.StatusUnprocessableEntity || out["code"] != "signature_invalid" {
			t.Errorf("%s: %d %v, want 422 signature_invalid", name, st, out)
		}
	}
	// The owner's own key over other bytes is no signature of the rotation.
	root, err := secureenclave.LoadRootSeed(w.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	events, kel, newest, err := theLogOf(ownLogForVerificationOf(t, w.machine, w.aid))
	if err != nil {
		t.Fatal(err)
	}
	key, at, err := theOwnersKeyForTheRotation(raw, root, w.aid, w.ownerAID, events, kel, newest)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := keri.EncodeIndexedSignature(ed25519.Sign(key, append([]byte("x"), raw...)), keri.SignaturePlace{Index: at.Index, Ondex: at.Ondex})
	if st, out := w.sendsARotationSignature(t, id, sig); st != http.StatusUnprocessableEntity {
		t.Errorf("the owner's signature of other bytes: %d %v, want 422", st, out)
	}
	if state, _ := w.status(t, id); state != restoreStateAwaitingOwners {
		t.Fatalf("the restore is %s after signatures that are not its owner's", state)
	}
	if got, _ := w.fresh.DataStore.GetEvents(w.aid); len(got) != len(events) {
		t.Fatalf("the machine recorded an event: %d, want %d", len(got), len(events))
	}

	// The owner's signature of the rotation is taken, once or twice.
	sig, _ = keri.EncodeIndexedSignature(ed25519.Sign(key, raw), keri.SignaturePlace{Index: at.Index, Ondex: at.Ondex})
	if st, out := w.sendsARotationSignature(t, id, sig); st != http.StatusOK {
		t.Fatalf("the owner's signature: %d %v", st, out)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
}

// ownLogForVerificationOf is an identity's log as s holds it, as records.
func ownLogForVerificationOf(t *testing.T, s *CoreServer, aid string) []map[string]interface{} {
	t.Helper()
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		t.Fatalf("no log of %s: %v", aid, err)
	}
	return ownLogForVerification(events)
}

// The owner's device signs the recovery rotation only as the rules allow it
// (ADR-087 Amendment 6, rules 6 and 9): a rotation that differs in any one
// thing the owner answers for is not signed.
func TestTheOwnersDeviceSignsOnlyTheRotationTheRulesAllow(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	raw := w.heldRotation(t, id)
	root, err := secureenclave.LoadRootSeed(w.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	events, kel, newest, err := theLogOf(ownLogForVerificationOf(t, w.machine, w.aid))
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	if _, _, err := theOwnersKeyForTheRotation(raw, root, w.aid, w.ownerAID, events, kel, newest); err != nil {
		t.Fatalf("the rotation the machine made is not signed: %v", err)
	}
	swap := func(old, new string) []byte {
		if !bytes.Contains(raw, []byte(old)) {
			t.Fatalf("the rotation does not hold %s: %s", old, raw)
		}
		return bytes.Replace(raw, []byte(old), []byte(new), 1)
	}
	otherKey := "D" + strings.Repeat("A", 43)
	otherDigest := "E" + strings.Repeat("A", 43)
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"another identity":            {swap(`"i":"`+w.aid+`"`, `"i":"`+otherDigest+`"`), "not a rotation of"},
		"an interaction":              {swap(`"t":"rot"`, `"t":"ixn"`), ""},
		"from another event":          {swap(`"p":"`+ev.PriorSAID+`"`, `"p":"`+otherDigest+`"`), "not made from the tip"},
		"at another place":            {swap(`"s":"1"`, `"s":"2"`), "not made from the tip"},
		"the owner's threshold":       {swap(`"kt":["1","0"]`, `"kt":["1","1"]`), "signing threshold"},
		"the machine alone":           {swap(`"kt":["1","0"]`, `"kt":["0","1"]`), "signing threshold"},
		"another owner key":           {swap(`"`+ev.Keys[1]+`"`, `"`+otherKey+`"`), "other than the log's"},
		"a third key":                 {swap(`"`+ev.Keys[1]+`"`, `"`+ev.Keys[1]+`","`+otherKey+`"`), "does not pair every owner"},
		"another next key":            {swap(`"`+ev.NextDigest[0]+`"`, `"`+otherDigest+`"`), "next key this device derived"},
		"another post-quantum digest": {swap(`"`+ev.NextDigest[1]+`"`, `"`+otherDigest+`"`), "post-quantum commitment"},
		"a third next key":            {swap(`"`+ev.NextDigest[1]+`"`, `"`+ev.NextDigest[1]+`","`+otherDigest+`"`), "does not pair every owner"},
		"a next threshold of one":     {swap(`"nt":["1","1"]`, `"nt":["1","0"]`), "next threshold"},
		"another owner named":         {swap(`"a":[{"i":"`+w.ownerAID+`"`, `"a":[{"i":"`+otherDigest+`"`), "names no owner"},
		"no owner named":              {swap(`"a":[{`, `"a":[],"x":[{`), ""},
		"a witness cut":               {swap(`"br":[]`, `"br":["`+kelWitness(t, kel)+`"]`), "changes the identity's witnesses"},
		"a witness added":             {swap(`"ba":[]`, `"ba":["B`+strings.Repeat("A", 43)+`"]`), "changes the identity's witnesses"},
		"no witness threshold":        {swap(`"bt":"1"`, `"bt":"0"`), "changes the identity's witnesses"},
	} {
		key, _, err := theOwnersKeyForTheRotation(c.raw, root, w.aid, w.ownerAID, events, kel, newest)
		if err == nil {
			zero(key)
			t.Errorf("%s: signed", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused as %q, want %q", name, err, c.want)
		}
	}
	// As another owner, or with a log that names another, nothing is signed.
	if _, _, err := theOwnersKeyForTheRotation(raw, root, w.aid, otherDigest, events, kel, newest); err == nil {
		t.Error("signed as an owner the log does not name")
	}
}

// kelWitness is a witness the log's founding names.
func kelWitness(t *testing.T, kel []map[string]interface{}) string {
	t.Helper()
	b, _ := kel[0]["b"].([]interface{})
	if len(b) == 0 {
		t.Fatal("the founding names no witness")
	}
	return b[0].(string)
}

// The machine checks the owner key an approval names before it writes
// anything: an approval that names none, or a key the owner did not commit
// to, is refused, and the machine is left holding no identity.
func TestAnApprovalNamingAKeyTheOwnerDidNotCommitToRestoresNothing(t *testing.T) {
	for name, change := range map[string]func(*restoreApproval){
		"no owner key": func(a *restoreApproval) { a.OwnerKey, a.OwnerNextDigest, a.OwnerNextPostQuantumDigest = "", "", "" },
		"another key": func(a *restoreApproval) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			a.OwnerKey = iacrypto.VerkeyQB64(pub)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.founded.srv.Close()
			w.told(t, store.ExchangeKindRestoreIdentity)
			id, body := w.lookedAndSigned(t)
			approval, err := readRestoreApproval(body.Approvals[0].Text)
			if err != nil {
				t.Fatal(err)
			}
			if approval.OwnerKey == "" || approval.OwnerNextDigest == "" || approval.OwnerNextPostQuantumDigest == "" {
				t.Fatalf("the device's approval names no owner key: %s", body.Approvals[0].Text)
			}
			change(&approval)
			text, _ := approval.text()
			owner, err := w.owner.ownerIdentityOf(w.aid)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := w.owner.signIndexedAsOwnerIdentity(owner, text)
			if err != nil {
				t.Fatal(err)
			}
			body.Approvals[0].Text, body.Approvals[0].Signatures = string(text), []string{sig}
			if st, out := w.approve(t, body); st != http.StatusAccepted {
				t.Fatalf("approve: %d %v", st, out)
			}
			if state, code := w.settledLive(t, id); state != restoreStateRefused || code != codeOwnerKeyNotCommitted {
				t.Fatalf("the restore ended %s (%s), want refused %s", state, code, codeOwnerKeyNotCommitted)
			}
			if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
				t.Fatalf("the machine holds %s after a refusal", held.AID)
			}
		})
	}
}

// A restore whose owner's device never signs its recovery rotation ends
// refused, and the machine is left as it began.
func TestARestoreItsOwnerNeverSignsEndsRefused(t *testing.T) {
	w := aCheckOfABackup(t)
	prev := restoreReceiptsWait
	restoreReceiptsWait = 500 * time.Millisecond
	t.Cleanup(func() { restoreReceiptsWait = prev })
	id := w.aRestoreAwaitingItsOwner(t)
	eventually(t, "the restore ends", func() bool {
		state, _ := w.status(t, id)
		return state == restoreStateRefused
	})
	if _, code := w.status(t, id); code != codeOwnerDidNotSign {
		t.Fatalf("refused %s, want %s", code, codeOwnerDidNotSign)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatalf("the machine holds %s after a refusal", held.AID)
	}
}

// An owner's device signs a restore's recovery rotation only with the
// machine's attestation of the new key the rotation names for it, made beside
// the key the restore it approved was attested with. A machine that answers,
// signed as the restore's own answers are, with no attestation, with one over
// another key, or with one made beside another backup key, gets no signature,
// and the restore still waits for its owner.
func TestAnOwnersDeviceSignsARestoresNewMachineKeyOnlyWithItsAttestation(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	approved := w.whatTheDeviceApproved(t, id)
	raw := w.heldRotation(t, id)
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := w.fresh.restoreStatusKey(id)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey := iacrypto.VerkeyQB64(otherPub)
	offerOf := func(key, backup string) string {
		o := pairingBeginResponse{PublicKey: ev.Keys[0], BackupSigningKey: backup, Attestation: attestTheseKeys(key, backup)}
		b, _ := json.Marshal(o)
		return string(b)
	}
	otherBackup := base64.StdEncoding.EncodeToString(otherPub)
	cases := []struct{ name, offer string }{
		{"no attestation", ""},
		{"an attestation of another key", offerOf(otherKey, approved.BackupSigningKey)},
		{"an attestation beside another backup key", offerOf(ev.Keys[0], otherBackup)},
	}
	machine := w.fresh.buildRouter()
	for _, c := range cases {
		stand := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/rotation") {
				machine.ServeHTTP(rw, r)
				return
			}
			text, _ := restoreRotationText(base64.StdEncoding.EncodeToString(raw), c.offer, id, r.URL.Query().Get("nonce"))
			sig, _ := signEventBytes(text, seed)
			writeJSON(rw, map[string]string{"answer": string(text), "signature": sig})
		}))
		asked := *approved
		asked.MachineURL = stand.URL + strings.TrimPrefix(approved.MachineURL, w.freshSrv.URL)
		err := w.owner.signTheRestoresRotation(&asked, false)
		stand.Close()
		if err == nil {
			t.Fatalf("%s: the owner's device signed the restore's rotation", c.name)
		}
		if state, _ := w.status(t, id); state != restoreStateAwaitingOwners {
			t.Fatalf("%s: the restore is %s", c.name, state)
		}
	}
	if err := w.owner.signTheRestoresRotation(approved, false); err != nil {
		t.Fatalf("the owner's device would not sign the attested new key: %v", err)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
}

// An organisation of two owners, either of whom meets the threshold alone, is
// restored by the founding owner's approval: the recovery rotation lists the
// machine's new key, the founding owner's revealed key and the other owner
// carried, and the founding owner's device signs it at its own place. The
// machine records it, and the restore goes live.
func TestARestoreByOneOwnersApprovalOfTwoGoesLive(t *testing.T) {
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) {
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, 1)
	})
	id := w.aRestoreAwaitingItsOwner(t)
	ev, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil || len(ev.Keys) != 3 {
		t.Fatalf("the held rotation does not list the machine's key and both owners': %+v %v", ev, err)
	}
	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatalf("the founding owner's device did not sign the rotation: %v", err)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	kel, err := w.fresh.KeriDriver.GetKel(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel.KEL)
	if !ok || len(owners) != 2 || owners[0].AID != w.ownerAID || owners[1].AID != deviceC {
		t.Fatalf("after the restore the log names %+v", owners)
	}
}
