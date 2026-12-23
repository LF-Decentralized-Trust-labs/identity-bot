package server

import (
	"crypto/ed25519"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/keyevent"
	"identity-agent-core/login"

	keri "github.com/grapeid/keri-go"
)

// The key a person owns an organisation with (purpose 7 of the key derivation
// contract) is a key of its own, proved by its own signature, and its
// generation is read from the organisation's log with no limit.

// A redeem whose owner key is the identifier's own key, or whose owner key did
// not sign, or signed something else, is refused before anything is recorded.
func TestARedeemIsRefusedUnlessItsOwnerKeySignedIt(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 41)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	// The identifier's own key given as the owner key, and signing as it.
	same := redeemBody(t, "tok-a", owner, owner.seed)
	same["owner_key"] = owner.key
	same["owner_signature"], same["owner_key_signature"] = resignedRedeem(t, same, owner.seed)
	if rec := redeemAt(t, r, "tok-a", same); rec.Code != http.StatusForbidden {
		t.Fatalf("an owner key that is the identifier's own was taken: %d %s", rec.Code, rec.Body)
	}
	unsigned := redeemBody(t, "tok-a", owner, owner.seed)
	delete(unsigned, "owner_key_signature")
	if rec := redeemAt(t, r, "tok-a", unsigned); rec.Code != http.StatusForbidden {
		t.Fatalf("an owner key that did not sign was taken: %d %s", rec.Code, rec.Body)
	}
	byAnother := redeemBody(t, "tok-a", owner, owner.seed)
	byAnother["owner_key_signature"] = byAnother["owner_signature"] // the identifier's, not the owner key's
	if rec := redeemAt(t, r, "tok-a", byAnother); rec.Code != http.StatusForbidden {
		t.Fatalf("an owner key signature made by another key was taken: %d %s", rec.Code, rec.Body)
	}
	// The next owner key without its post-quantum digest, and the key after
	// next without its own: an owner's next key is never committed to without
	// the post-quantum key beside it.
	for name, change := range map[string]func(map[string]interface{}){
		"no post-quantum digest beside the next owner key": func(b map[string]interface{}) { b["owner_next_post_quantum_digest"] = "" },
		"the key after next with no post-quantum digest": func(b map[string]interface{}) {
			b["owner_after_next_key"] = iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(204)).Public().(ed25519.PublicKey))
		},
	} {
		body := redeemBody(t, "tok-a", owner, owner.seed)
		change(body)
		body["owner_signature"], _ = resignedRedeem(t, body, owner.seed)
		body["owner_key_signature"] = ownerKeySignatureOver(t, body)
		if rec := redeemAt(t, r, "tok-a", body); rec.Code != http.StatusForbidden {
			t.Fatalf("%s was taken: %d %s", name, rec.Code, rec.Body)
		}
	}
	// Nor the key after next, a field the redeem still carries and sends empty.
	after := redeemBody(t, "tok-a", owner, owner.seed)
	after["owner_after_next_key"] = owner.key
	if pq, err := iacrypto.PostQuantumNextKeyFromSeed(seedOf(205)); err == nil {
		after["owner_after_next_post_quantum_digest"] = pq.Digest
	}
	after["owner_signature"], _ = resignedRedeem(t, after, owner.seed)
	after["owner_key_signature"] = ownerKeySignatureOver(t, after)
	if rec := redeemAt(t, r, "tok-a", after); rec.Code != http.StatusForbidden {
		t.Fatalf("an owner key after next that is the identifier's own was taken: %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)
	if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed)); rec.Code != http.StatusOK {
		t.Fatalf("an honest redeem was refused: %d %s", rec.Code, rec.Body)
	}
}

// anOrganisationsLog is a log whose newest establishment event commits to
// the digests given and lists the keys given, as events this device reads.
func anOrganisationsLog(t *testing.T, keys [][]string, next [][]string) []*keri.Event {
	t.Helper()
	var out []*keri.Event
	prior := ""
	for i := range keys {
		var raw []byte
		var err error
		if i == 0 {
			raw, err = keri.BuildInception(keri.InceptionInput{Keys: keys[0], NextDigests: next[0], Derivation: "self-addressing"})
		} else {
			raw, err = keri.BuildRotation(keri.RotationInput{Prefix: out[0].Identifier, Keys: keys[i], PriorSAID: prior, SN: i, NextDigests: next[i]})
		}
		if err != nil {
			t.Fatal(err)
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		prior = ev.SAID
		out = append(out, ev)
	}
	return out
}

// Which owner key comes next is read from the organisation's log: the one its
// newest establishment event commits to, however many ownership changes came
// before, and for an owner it has never named, the first. There is no limit
// of two.
func TestTheNextOwnerKeyIsReadFromTheOrganisationsLogWithNoLimit(t *testing.T) {
	root := make([]byte, 64)
	for i := range root {
		root[i] = byte(i * 3)
	}
	const owner = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
	key := func(g uint32) string {
		k, err := ownerKeyAt(root, owner, g)
		if err != nil {
			t.Fatal(err)
		}
		return iacrypto.VerkeyQB64(k.Public().(ed25519.PublicKey))
	}
	digest := func(g uint32) string {
		d, err := iacrypto.NextKeyDigest(key(g))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	machine := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(90)).Public().(ed25519.PublicKey))
	machineNext, _ := iacrypto.NextKeyDigest(iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(91)).Public().(ed25519.PublicKey)))

	// Never named: the first.
	if g, err := ownerGenerationIn(root, owner, anOrganisationsLog(t, [][]string{{machine}}, [][]string{{machineNext}})); err != nil || g != 0 {
		t.Fatalf("an owner the log never named starts at %d (%v), want 0", g, err)
	}
	// Named in five ownership changes: each reveals the next and commits to
	// the one after, so the sixth is generation 5.
	keys, next := [][]string{{machine}}, [][]string{{machineNext}}
	for g := uint32(0); g < 5; g++ {
		keys = append(keys, []string{key(g)})
		next = append(next, []string{digest(g + 1)})
	}
	if g, err := ownerGenerationIn(root, owner, anOrganisationsLog(t, keys, next)); err != nil || g != 5 {
		t.Fatalf("after five ownership changes the next owner key is %d (%v), want 5", g, err)
	}
	// What the newest event commits to decides, not a count of what came
	// before: a log that listed generation 0 and committed to generation 3
	// is next signed with generation 3.
	keys, next = [][]string{{machine}, {key(0)}}, [][]string{{machineNext}, {digest(3)}}
	if g, err := ownerGenerationIn(root, owner, anOrganisationsLog(t, keys, next)); err != nil || g != 3 {
		t.Fatalf("a log committing to generation 3 is next signed with %d (%v), want 3", g, err)
	}
	// Removed after naming generation 2 and no longer committed to: the next
	// one the log has not seen, so no revealed key is used again.
	keys, next = [][]string{{machine}, {key(0)}, {key(1)}, {key(2)}, {machine}}, [][]string{{machineNext}, {digest(1)}, {digest(2)}, {digest(3)}, {machineNext}}
	if g, err := ownerGenerationIn(root, owner, anOrganisationsLog(t, keys, next)); err != nil || g != 3 {
		t.Fatalf("an owner removed after generation 2 comes back at %d (%v), want 3", g, err)
	}
}

// A phone's owner key signs a ceremony's rotation only where that rotation
// names the owner identity it was made for as an owner.
func TestAnOwnerKeySignsNoRotationThatDoesNotNameItsOwner(t *testing.T) {
	o := aFoundedOrganisation(t)
	cAID := o.aProvenPerson(t, 84, 20)
	r := o.theFoundersDevice(t, "tok")
	c, cs := o.people[cAID], []anIncomingOwner{o.bindingOf(t, cAID)}
	// The founding owner removed, as the person was told: a rotation naming
	// only C, which the founding owner's key does not sign.
	without := o.aRotation(t, aChange{keys: []string{o.theMachinesKey(t), c[0].key()}, kt: `["1","0"]`,
		next: o.pairOf(t, cAID, 1), nt: `[["1","1"]]`, owners: []string{cAID}})
	if a := askTheDeviceToAdd(t, r, "tok", without, 1, cs, o.a.OwnerAID); a.code != http.StatusConflict || len(a.sig) != 0 ||
		!strings.Contains(a.body, "does not name") {
		t.Fatalf("a rotation not naming this owner was answered %d (%s)", a.code, a.body)
	}
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	named := o.aRotation(t, o.bringingIn(t, cAID))
	if a := askTheDeviceToAdd(t, r, "tok", named, 1, cs); !a.signedWith(founder1, named) {
		t.Fatalf("a rotation naming this owner was not signed: %d %s", a.code, a.body)
	}
}

// An OpenID Connect client_id is a party only once its key log is verified.
// One that is not, is refused, and no relationship is made for it.
func TestAnOIDCClientThatIsNotAVerifiedIdentifierIsRefused(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	if err := s.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	s.loginHandler.DevRelay = "http://127.0.0.1:1"
	q := "client_id=" + "E" + strings.Repeat("A", 43) + "&redirect_uri=https://rp.example/cb&response_type=id_token&scope=openid&nonce=n&state=s"
	rec := httptest.NewRecorder()
	s.handleOIDCAuthorize(rec, httptest.NewRequest(http.MethodGet, "/x/oidc/authorize?"+q, nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unverified client_id was answered %d (%s)", rec.Code, rec.Body)
	}
	if n := len(s.loginHandler.Store.All()); n != 0 {
		t.Fatalf("%d relationships were made for a client nobody verified", n)
	}
}

// Nothing a person's key with a named party (purpose 2) signs, other than its
// own founding event, and nothing an owner key (purpose 7) signs outside the
// ceremony signer, reads as a key event: the vouch, the redeem's text, the
// joining statement and the invite poll are each refused by a KERI parser.
func TestWhatARelationshipOrOwnerKeySignsIsNeverAKeyEvent(t *testing.T) {
	vouch, _ := json.Marshal(map[string]string{"v": "VOUCH1", "action": "sign_org", "signer_aid": "EA", "org_aid": "EB", "name": "n"})
	redeem := SignerRedeemSigningInput(SignerAcceptance{InviteToken: "t", PairwiseAID: "EA", PublicKey: "DK", OwnerKeys: testOwnerKeys()})
	poll := []byte(InvitePollText("tok", "2026-12-03T00:00:00Z", "nonce"))
	claim, err := prepareFoundingText(prepareFoundingRequest{AdoptionCode: "t", OwnerAID: "EA", OwnerKey: "DK",
		OwnerNextDigest: "EN", OwnerNextPostQuantumDigest: "EP"}, pairingBeginResponse{PublicKey: "DM"}, ownerKeyRole)
	if err != nil {
		t.Fatal(err)
	}
	digest := digestOfSeed(t, make([]byte, 32))
	given, err := aBackupKeyStatement{Organisation: digest, PriorSAID: digest, OwnerAID: digest, PublicKeyB64: "k", OwnerBytesB64: "b", Ask: digest}.text()
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"the statement giving a backup key": given, "the vouch": vouch, "the redeem's text": redeem, "the invite poll": poll,
		"the founding's claim": claim} {
		if keyevent.ReadsAsOne(b) {
			t.Errorf("%s reads as a key event", name)
		}
	}
}

// An owner key is made in six places only: where the person enrols as an
// owner (its one proof), in the ceremony signer, which signs only an
// establishment event of the organisation that names it and keeps the rules
// (rule 6), where the founding
// owner's device asks a machine to prepare a founding (its claim to be the
// key the founding lists, ADR-087 Amendment 6, rule 2), where a restore by
// the owner's words makes the recovery rotation, which signs only that
// establishment event of the organisation that names it (rule 9), where
// the owner's device signs the recovery rotation of a restore it approved,
// once it has checked that rotation names it and nobody else (rule 9), and
// where the owner's device gives the organisation the public key its backups
// are sealed to, in a statement with a role of its own (ADR-029 Amendment 17).
// Another maker of an owner key would be another thing it signs.
func TestAnOwnerKeyIsMadeOnlyWhereItMaySign(t *testing.T) {
	allowed := map[string]bool{
		"ask_add_signer.go": true, // the enrolment proof
		"a_redeemed_ceremony_invite_signs_its_rotation.go":               true, // the ceremony signer
		"an_owners_device_signs_only_a_rotation_that_keeps_the_rules.go": true, // the ceremony signer's check of its own place
		"a_phone_commits_a_post_quantum_next_digest.go":                  true, // where it is defined, and digested
		"an_owners_device_founds_a_machine_by_anchoring_it.go":           true, // the founding's claim
		"a_recovery_rotation_is_named_by_the_owners.go":                  true, // a restore by the owner's words
		"an_owners_device_signs_a_restores_rotation.go":                  true, // the owner's device, signing a restore's recovery rotation
		"ask_give_backup_key.go":                                         true, // the statement giving a backup key
		"the_owner_identity_that_agreed_to_own.go":                       true, // compared with the keys a log lists: signs nothing
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		for name, f := range pkg.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "ownerKeyAt" {
					base := name[strings.LastIndex(name, "/")+1:]
					if !allowed[base] {
						t.Errorf("%s makes an owner key", base)
					}
				}
				return true
			})
		}
	}
}

// ownerKeySignatureOver is the test owner key's signature over a body's text.
func ownerKeySignatureOver(t *testing.T, body map[string]interface{}) string {
	t.Helper()
	sig, _ := resignedRedeem(t, body, redeemOwnerKeySeed())
	return sig
}

// resignedRedeem signs a redeem body's text again, after a change, with seed
// as both the identifier and the owner key: the two signatures it carries.
func resignedRedeem(t *testing.T, body map[string]interface{}, seed []byte) (string, string) {
	t.Helper()
	str := func(k string) string { v, _ := body[k].(string); return v }
	a := SignerAcceptance{
		InviteToken: "tok-a", PairwiseAID: str("pairwise_aid"), PublicKey: str("public_key"), Name: str("name"),
		OOBI: str("oobi"), MachineOwnerAID: str("machine_owner_aid"), BackupSealPublicKeyB64: str("backup_seal_public_key_b64"),
		VouchSig: str("vouch_sig"), VouchPayload: str("vouch_payload"),
		OwnerKeys: OwnerKeys{OwnerKey: str("owner_key"), OwnerNextKey: str("owner_next_key"),
			OwnerNextPostQuantumDigest: str("owner_next_post_quantum_digest"), OwnerAfterNextKey: str("owner_after_next_key"),
			OwnerAfterNextPostQuantumDigest: str("owner_after_next_post_quantum_digest")},
	}
	sig, err := login.SignString(string(SignerRedeemSigningInput(a)), seed)
	if err != nil {
		t.Fatal(err)
	}
	return sig, sig
}
