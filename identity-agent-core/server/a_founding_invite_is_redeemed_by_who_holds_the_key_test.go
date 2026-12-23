package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"identity-agent-core/devicekind"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// Redeeming a founding invite proves control of the identity it names.
//
// The invite token travels in a link or a QR code, and the identifier the
// organisation's inception names as its owner is public: the inception is its
// identifier's own content. So the token and the identifier together are
// something a third party can hold, and a redeem that asked for nothing more
// sealed whatever key came with them. These run through the real route, with a
// real key log and a real signature checked by the real KERI engine.

// aPairwiseIdentity is an identity of the kind an owner's device mints for one
// relationship: an inception it signed itself, and nothing after it.
type aPairwiseIdentity struct {
	seed []byte
	aid  string
	key  string
	kel  []map[string]interface{}
}

func aPairwiseIdentityFrom(t *testing.T, b byte) aPairwiseIdentity {
	t.Helper()
	seed := seedOf(b)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	next := ed25519.NewKeyFromSeed(seedOf(b + 100)).Public().(ed25519.PublicKey)
	icp, err := iacrypto.BuildEd25519InceptionOfAnEarlierScheme(pub, next)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(raw), seed)
	if err != nil {
		t.Fatal(err)
	}
	return aPairwiseIdentity{
		seed: seed, aid: icp.AID, key: iacrypto.VerkeyQB64(pub),
		kel: []map[string]interface{}{{"raw_bytes_b64": icp.RawBytesB64, "cesr_signature": sig}},
	}
}

// redeemBody is what an owner's device sends to redeem token as id, signed by
// signer and presenting id's key log. An honest device signs as itself.
func redeemBody(t *testing.T, token string, id aPairwiseIdentity, signer []byte) map[string]interface{} {
	t.Helper()
	return signedRedeem(t, SignerAcceptance{
		InviteToken:  token,
		PairwiseAID:  id.aid,
		PublicKey:    id.key,
		OwnerKeys:    testOwnerKeys(),
		Name:         "Sam Founder",
		VouchSig:     "a vouch the founding path does not read",
		VouchPayload: "{}",
		OwnerKEL:     id.kel,
	}, func(text []byte) string {
		sig, err := login.SignString(string(text), signer)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
}

// signedRedeem is the request body for a, with its signed text signed by sign.
func signedRedeem(t *testing.T, a SignerAcceptance, sign func([]byte) string) map[string]interface{} {
	t.Helper()
	// "{}" stands for the agreement an honest device makes: to own the
	// organisation these tests use, at this invite, signed as the redeem is.
	if a.VouchPayload == "{}" {
		a.VouchPayload = string(ownershipVouchText(a.PairwiseAID, "EORG", a.InviteToken, a.Name))
		a.VouchSig = sign([]byte(a.VouchPayload))
	}
	if a.BackupSealPublicKeyB64 == "" {
		a = givesABackupKey(t, a)
	}
	ownerSig, err := login.SignString(string(SignerRedeemSigningInput(a)), redeemOwnerKeySeed())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"pairwise_aid":                         a.PairwiseAID,
		"name":                                 a.Name,
		"public_key":                           a.PublicKey,
		"owner_key":                            a.OwnerKey,
		"owner_next_key":                       a.OwnerNextKey,
		"owner_next_post_quantum_digest":       a.OwnerNextPostQuantumDigest,
		"owner_after_next_key":                 a.OwnerAfterNextKey,
		"owner_after_next_post_quantum_digest": a.OwnerAfterNextPostQuantumDigest,
		"oobi":                                 a.OOBI,
		"machine_owner_aid":                    a.MachineOwnerAID,
		"backup_seal_public_key_b64":           a.BackupSealPublicKeyB64,
		"backup_seal_owner_bytes_b64":          a.BackupSealOwnerBytesB64,
		"vouch_sig":                            a.VouchSig,
		"vouch_payload":                        a.VouchPayload,
		"owner_kel":                            a.OwnerKEL,
		"owner_signature":                      sign(SignerRedeemSigningInput(a)),
		"owner_key_signature":                  ownerSig,
	}
}

// redeemOwnerKeySeed is the seed of the owner key a test's redeem gives, and
// testOwnerKeys the owner keys it gives with it.
func redeemOwnerKeySeed() []byte { return seedOf(201) }

func testOwnerKeys() OwnerKeys {
	pq := func(b byte) string {
		k, err := iacrypto.PostQuantumNextKeyFromSeed(seedOf(b))
		if err != nil {
			panic(err)
		}
		return k.Digest
	}
	return OwnerKeys{
		OwnerKey:                   iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(redeemOwnerKeySeed()).Public().(ed25519.PublicKey)),
		OwnerNextKey:               iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(202)).Public().(ed25519.PublicKey)),
		OwnerNextPostQuantumDigest: pq(203),
	}
}

// anOrganisationAnchoring is an organisation whose inception names owner, with
// nothing sealed yet, the given founding invites outstanding, and the real
// KERI engine checking every key log presented to it. It is held on a
// person's own computer, where the anchor decides who a founding invite
// seals: a machine that holds an identity seals nobody by one (ADR-087
// Amendment 6, rule 11, TestAFoundingInviteCannotSealSomebodyTheLogNeverNamed).
func anOrganisationAnchoring(t *testing.T, owner string, tokens ...string) (*CoreServer, http.Handler) {
	t.Helper()
	s := serverWithIdentity(t, "EORG")
	s.kind = devicekind.PersonsDevice
	real := startedEngine(t)
	s.KeriDriver = &driverfake.Engine{
		GetKelFunc: func(string) (*drivers.DriverKelResponse, error) {
			return &drivers.DriverKelResponse{AID: "EORG", KEL: []map[string]interface{}{{
				"t": "icp", "i": "EORG",
				"a": []interface{}{map[string]interface{}{"i": owner, "s": "0", "d": owner}},
			}}}, nil
		},
		ValidateKELFunc:      real.ValidateKEL,
		ValidateKELBytesFunc: real.ValidateKELBytes,
	}
	st, err := asset.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.assetHandler = &asset.Handler{Store: st}
	for _, tok := range tokens {
		// Minted by an organisation that has its identity, as its record says.
		if err := st.CreateEmployeeInvite(asset.EmployeeInvite{
			Token: tok, Role: "Super Admin", IsSigner: true, SiteAID: "EORG"}); err != nil {
			t.Fatal(err)
		}
	}
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) { s.mountSignerRoutes(r) })
	return s, r
}

func redeemAt(t *testing.T, r http.Handler, token string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/api/signer/invites/"+token+"/redeem", bytes.NewReader(b)))
	return rec
}

// nothingWasSealed fails the test if a refused redeem left an owner behind.
func nothingWasSealed(t *testing.T, s *CoreServer) {
	t.Helper()
	if sealed, err := s.sealedOwnerAuthority(); err == nil && sealed != nil {
		t.Fatalf("a refused redeem sealed an owner: %+v", sealed)
	}
}

// THE FAULT. A third party who has the invite link and reads the anchored
// owner's identifier redeems first, naming that identifier with a key of their
// own. Accepted, that key is sealed as the owner's, and ownerAuthority answers
// with it: the real owner's own log never reaches the stranger's key, so the
// seal outranks it for good.
func TestAStrangerWithTheInviteCannotRedeemAsTheAnchoredOwner(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 11)
	stranger := aPairwiseIdentityFrom(t, 12)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	// Exactly what a stranger can send today: the anchored identifier, their
	// own key, and a vouch that is only required to be present. With a backup
	// key, so the proof is what refuses them.
	gives := givesABackupKey(t, SignerAcceptance{PairwiseAID: stranger.aid})
	rec := redeemAt(t, r, "tok-a", map[string]interface{}{
		"backup_seal_public_key_b64":  gives.BackupSealPublicKeyB64,
		"backup_seal_owner_bytes_b64": gives.BackupSealOwnerBytesB64,

		"pairwise_aid":    owner.aid,
		"public_key":      stranger.key,
		"next_public_key": "DNEXT",
		"vouch_sig":       "anything",
	})
	if rec.Code != http.StatusForbidden {
		oa, _ := s.ownerAuthority()
		t.Fatalf("a stranger holding the invite was accepted as %s, and the organisation now "+
			"answers to their key (%+v)", owner.aid, oa)
	}
	nothingWasSealed(t, s)

	// And with a proof made by the stranger's own identity: it proves they hold
	// an identity, not the one they named.
	body := redeemBody(t, "tok-a", stranger, stranger.seed)
	body["pairwise_aid"] = owner.aid
	if rec := redeemAt(t, r, "tok-a", body); rec.Code != http.StatusForbidden {
		t.Fatal("a proof for one identity was accepted as control of another")
	}
	nothingWasSealed(t, s)

	// The invite was handed back each time, so the real owner can still found.
	if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed)); rec.Code != http.StatusOK {
		t.Fatalf("the real owner was refused after the stranger's attempts: %d %s", rec.Code, rec.Body)
	}
}

// The honest case, end to end. Without it every refusal here would be met by a
// route that refuses everybody.
func TestTheOwnerWhoHoldsTheAnchoredIdentityRedeems(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 21)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed))
	if rec.Code != http.StatusOK {
		t.Fatalf("an honest redeem was refused: %d %s", rec.Code, rec.Body)
	}
	oa, err := s.ownerAuthority()
	if err != nil || oa.AID != owner.aid || oa.PublicKey != owner.key {
		t.Fatalf("the organisation does not answer to the owner who redeemed: %+v (%v)", oa, err)
	}
}

// A proof made for one invite is not accepted for another: the token is in what
// is signed.
func TestAProofMadeForAnotherInviteIsRefused(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 31)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a", "tok-b")

	captured := redeemBody(t, "tok-b", owner, owner.seed)
	if rec := redeemAt(t, r, "tok-a", captured); rec.Code != http.StatusForbidden {
		t.Fatal("a proof signed for one invite redeemed another")
	}
	nothingWasSealed(t, s)
}

// A log that verifies is not enough: the signature has to be made by the key
// that log puts in force, and the key offered has to be that key.
func TestALogThatVerifiesButWhoseKeyDidNotSignIsRefused(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 41)
	stranger := aPairwiseIdentityFrom(t, 42)

	t.Run("signed by another key", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		// The owner's real log, the owner's key, and the stranger's signature.
		if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, stranger.seed)); rec.Code != http.StatusForbidden {
			t.Fatal("a signature by a key the log does not put in force was accepted")
		}
		nothingWasSealed(t, s)
	})

	t.Run("another key offered", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		// The owner's real log, offered with the stranger's key and signed by it.
		id := owner
		id.key = stranger.key
		if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", id, stranger.seed)); rec.Code != http.StatusForbidden {
			t.Fatal("a key the owner's log does not put in force was offered and accepted")
		}
		nothingWasSealed(t, s)
	})

	t.Run("no proof at all", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		body := redeemBody(t, "tok-a", owner, owner.seed)
		delete(body, "owner_signature")
		rec := redeemAt(t, r, "tok-a", body)
		if rec.Code != http.StatusForbidden {
			t.Fatal("a redeem with no signature was accepted")
		}
		if !strings.Contains(rec.Body.String(), "signature") {
			t.Fatalf("the refusal does not say what is missing: %s", rec.Body)
		}
		nothingWasSealed(t, s)
	})
}

// What the owner signs covers every field the redeem receives, so none of them
// can be changed on the way while the signature still verifies.
//
// The fields are read from SignerRedeemRequest itself, the type the route
// decodes and records from, so a field added there and not passed into what is
// signed fails here without anybody remembering to list it.
func TestEveryFieldTheRedeemRecordsIsSigned(t *testing.T) {
	// The proof, and the binding statement of a person a ceremony brings in,
	// which is signed on its own by owner_binding_signature and checked
	// against the keys this request gives (aBindingDoesNotHold).
	proof := map[string]bool{"owner_kel": true, "owner_signature": true, "owner_key_signature": true,
		"owner_binding": true, "owner_binding_signature": true}
	var tags []string
	var walk func(reflect.Type, []int)
	paths := map[string][]int{}
	walk = func(ty reflect.Type, at []int) {
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			idx := append(append([]int{}, at...), i)
			if f.Anonymous {
				walk(f.Type, idx)
				continue
			}
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if tag == "" || proof[tag] {
				continue
			}
			if f.Type.Kind() != reflect.String {
				t.Fatalf("%s is not a string, and this test can only vary strings: extend it", tag)
			}
			tags = append(tags, tag)
			paths[tag] = idx
		}
	}
	walk(reflect.TypeOf(SignerRedeemRequest{}), nil)
	if len(tags) < 11 {
		t.Fatalf("found only %d fields in the request: %v", len(tags), tags)
	}

	var base SignerRedeemRequest
	bv := reflect.ValueOf(&base).Elem()
	for _, tag := range tags {
		bv.FieldByIndex(paths[tag]).SetString("value of " + tag)
	}
	want := string(SignerRedeemSigningInput(base.Acceptance("t")))
	if string(SignerRedeemSigningInput(base.Acceptance("u"))) == want {
		t.Error("the invite token is not in what the owner signs")
	}
	for _, tag := range tags {
		changed := base
		reflect.ValueOf(&changed).Elem().FieldByIndex(paths[tag]).SetString("changed")
		if string(SignerRedeemSigningInput(changed.Acceptance("t"))) == want {
			t.Errorf("%s is received and recorded but not in what the owner signs", tag)
		}
	}
	// And it can never be mistaken for what a machine's claimer signs.
	claim, _ := prepareFoundingText(prepareFoundingRequest{AdoptionCode: "t", OwnerAID: "E1"},
		pairingBeginResponse{Challenge: "t", PublicKey: "D1"}, prepareFoundingRole)
	if want == string(claim) {
		t.Error("a redeem's signed text equals a pairing claim's")
	}
}

// What an owner's device actually sends, received by the real route. Fails if
// the device stops sending the proof, signs other bytes than the route checks,
// presents a log the route cannot verify, or agrees as anything but the owner
// identity the organisation's log names (ADR-030 Amendment 5).
func TestADevicesOwnRedeemIsAcceptedByTheRoute(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation is on this machine in the test
	device := adoptingOwner(t)            // can mint the identity it would own a machine with
	owner, _, err := device.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	org, r := anOrganisationAnchoring(t, owner, "tok")
	srv := httptest.NewServer(r)
	defer srv.Close()

	if err := signOrgRedeemNamedFor(t, device, srv.URL, owner); err != nil {
		t.Fatalf("the organisation refused the device's own redeem: %v", err)
	}
	oa, err := org.ownerAuthority()
	if err != nil || oa.AID != owner {
		t.Fatalf("the organisation does not answer to the owner identity that redeemed: %+v (%v)", oa, err)
	}
}

// aProvenAcceptance is an acceptance of token by id that proves control of it,
// for a test about a guard that runs after the proof: without one it would be
// refused before reaching the guard, and pass while testing nothing.
func aProvenAcceptance(t *testing.T, token, org string, id aPairwiseIdentity) SignerAcceptance {
	t.Helper()
	a := SignerAcceptance{InviteToken: token, PairwiseAID: id.aid, PublicKey: id.key, OwnerKEL: id.kel, OwnerKeys: testOwnerKeys()}
	a = givesABackupKey(t, a)
	// The agreement to own org at this invite, as an honest device signs it.
	a.VouchPayload = string(ownershipVouchText(id.aid, org, token, ""))
	vouchSig, err := login.SignString(a.VouchPayload, id.seed)
	if err != nil {
		t.Fatal(err)
	}
	a.VouchSig = vouchSig
	sig, err := login.SignString(string(SignerRedeemSigningInput(a)), id.seed)
	if err != nil {
		t.Fatal(err)
	}
	a.OwnerSignature = sig
	if a.OwnerKeySignature, err = login.SignString(string(SignerRedeemSigningInput(a)), redeemOwnerKeySeed()); err != nil {
		t.Fatal(err)
	}
	return a
}

// The signed bytes are plain JSON another implementation can rebuild: sorted
// keys, no whitespace, no trailing newline, an address written as it is, and
// U+2028 and U+2029 written as \u2028 and \u2029, the two characters
// encoding/json escapes whatever it is told. These are the vectors another
// implementation checks its bytes against.
func TestTheSignedRedeemTextIsPlainSortedJSON(t *testing.T) {
	vectors := []struct {
		in   SignerAcceptance
		want string
	}{{
		in: SignerAcceptance{InviteToken: "tok", PairwiseAID: "EA", PublicKey: "DK",
			OOBI: "https://x/oobi?a=1&b=2", Name: "Ann <Ops>"},
		want: `{"backup_seal_public_key_b64":"","invite_token":"tok","machine_owner_aid":"","name":"Ann <Ops>",` +
			`"oobi":"https://x/oobi?a=1&b=2","owner_after_next_key":"","owner_after_next_post_quantum_digest":"",` +
			`"owner_key":"","owner_next_key":"","owner_next_post_quantum_digest":"","pairwise_aid":"EA","public_key":"DK",` +
			`"role":"redeem_signer_invite","vouch_payload":"","vouch_sig":""}`,
	}, {
		in: SignerAcceptance{InviteToken: "tok", PairwiseAID: "EA", PublicKey: "DK",
			Name: "Zoë\u2028Line\u2029Para\t\"q\"\\"},
		want: `{"backup_seal_public_key_b64":"","invite_token":"tok","machine_owner_aid":"",` +
			`"name":"Zoë\u2028Line\u2029Para\t\"q\"\\","oobi":"","owner_after_next_key":"",` +
			`"owner_after_next_post_quantum_digest":"","owner_key":"","owner_next_key":"",` +
			`"owner_next_post_quantum_digest":"","pairwise_aid":"EA","public_key":"DK",` +
			`"role":"redeem_signer_invite","vouch_payload":"","vouch_sig":""}`,
	}}
	for i, v := range vectors {
		if got := string(SignerRedeemSigningInput(v.in)); got != v.want {
			t.Errorf("vector %d: the signed text is\n%s\nwant\n%s", i, got, v.want)
		}
	}
}

// A redeem larger than any honest one is refused before it is read, and the
// invite is not spent by it.
func TestAnOversizedRedeemIsRefusedAndTheInviteKept(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 51)
	_, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	huge := `{"pairwise_aid":"` + strings.Repeat("E", maxSignerRedeemBody) + `"}`
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/invites/tok-a/redeem",
		strings.NewReader(huge)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("an oversized redeem was answered %d %s", rec.Code, rec.Body)
	}
	if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed)); rec.Code != http.StatusOK {
		t.Fatalf("the invite was spent by the oversized redeem: %d %s", rec.Code, rec.Body)
	}
}

// An ownership ceremony's invite is redeemed through the same route, and the
// same proof is asked for before the acceptance is recorded.
func TestACeremonyInviteIsRedeemedOnlyOnProof(t *testing.T) {
	founder := aPairwiseIdentityFrom(t, 61)
	joiner := aPairwiseIdentityFrom(t, 62)
	s, r := anOrganisationAnchoring(t, founder.aid, "tok-a")
	ceremonyMu.Lock()
	err := s.saveCeremony(collecting("Ada", "Grace")) // two, so one acceptance does not complete it
	ceremonyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	accepted := func() CeremonyInvitee {
		ceremonyMu.Lock()
		defer ceremonyMu.Unlock()
		c, err := s.loadCeremony()
		if err != nil || c == nil {
			t.Fatalf("the ceremony could not be read: %v", err)
		}
		return c.Invited[0]
	}

	body := redeemBody(t, "tok-a", joiner, joiner.seed)
	delete(body, "owner_signature")
	if rec := redeemAt(t, r, "tok-a", body); rec.Code != http.StatusForbidden {
		t.Fatalf("a ceremony invite was redeemed with no proof: %d %s", rec.Code, rec.Body)
	}
	if got := accepted(); !got.AcceptedAt.IsZero() || got.PublicKey != "" {
		t.Fatalf("a refused redeem recorded an acceptance: %+v", got)
	}

	rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", joiner, joiner.seed))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted"`) {
		t.Fatalf("a proven ceremony redeem was not accepted: %d %s", rec.Code, rec.Body)
	}
	// What goes in the organisation's key state is the owner key, never the
	// identifier's own key: the two are made for different purposes.
	owner := testOwnerKeys()
	if got := accepted(); got.OwnerAID != joiner.aid || got.PublicKey != owner.OwnerKey || got.NextPublicKey != owner.OwnerNextKey {
		t.Fatalf("the acceptance recorded is not the one proven: %+v", got)
	}
	if got := accepted(); got.PublicKey == joiner.key {
		t.Fatal("the organisation would list the identifier's own key as an owner key")
	}
	nothingWasSealed(t, s)
}

// redeemAsController is a redeem by a controller whose log is presented as
// kel and whose text is signed by signer, offering signer's key.
func redeemAsController(t *testing.T, c *rotatingController, kel []map[string]interface{}, signer keri.Signer) map[string]interface{} {
	t.Helper()
	key, err := signer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return signedRedeem(t, SignerAcceptance{
		InviteToken: "tok-a", PairwiseAID: c.aid, PublicKey: key, OwnerKeys: testOwnerKeys(),
		VouchSig: "v", VouchPayload: "{}", OwnerKEL: kel,
	}, func(text []byte) string { return sign(t, signer, text) })
}

// THE CONCESSION, PINNED. An identity that names no witnesses rotates; somebody
// holding its retired key presents its log cut short before the rotation and
// signs with the retired key. Nobody can be asked about a history its identity
// asked nobody to keep, so this redeems. It is bounded only by the invite's
// lifetime and the secrecy of its link (verifyTheRedeemerHoldsTheIdentity).
// If this starts failing, the concession has been closed: say so where it is
// documented rather than deleting the test.
func TestARetiredKeyWithALogCutShortRedeemsWhereNoWitnessIsNamed(t *testing.T) {
	c := newRotatingControllerWitnessedByToad(t, "owner", 0)
	_ = signedRotation(t, c) // it rotates; the rotation is not shown
	s, r := anOrganisationAnchoring(t, c.aid, "tok-a")

	rec := redeemAt(t, r, "tok-a", redeemAsController(t, c,
		[]map[string]interface{}{inceptionRecordOf(c)}, c.signers[0]))
	if rec.Code != http.StatusOK {
		t.Fatalf("the concession no longer holds (%d %s): update the comment on "+
			"verifyTheRedeemerHoldsTheIdentity and the ADR that states it", rec.Code, rec.Body)
	}
	retired, _ := c.signers[0].PublicKey()
	if oa, err := s.ownerAuthority(); err != nil || oa.PublicKey != retired {
		t.Fatalf("expected the retired key to be sealed, as the concession says: %+v (%v)", oa, err)
	}
}

// Where the identity names a witness, the same cut-short log is refused: the
// witness holds the rotation, and a longer history it holds contradicts the
// one presented. The whole log, signed by the key in force, still redeems.
func TestARetiredKeyIsRefusedWhereTheIdentityNamesWitnesses(t *testing.T) {
	w := newStandInWitness(t)
	c := newRotatingControllerWitnessedBy(t, "owner", w.key)
	rot := signedRotation(t, c)
	w.held[c.aid] = []map[string]interface{}{inceptionRecordOf(c), rot}
	s, r := anOrganisationAnchoring(t, c.aid, "tok-a")

	rec := redeemAt(t, r, "tok-a", redeemAsController(t, c,
		[]map[string]interface{}{inceptionRecordOf(c)}, c.signers[0]))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not the whole history") {
		t.Fatalf("a retired key with a cut-short log was not refused for it: %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)

	rec = redeemAt(t, r, "tok-a", redeemAsController(t, c,
		[]map[string]interface{}{inceptionRecordOf(c), rot}, c.signers[1]))
	if rec.Code != http.StatusOK {
		t.Fatalf("the whole log, signed by the key in force, was refused: %d %s", rec.Code, rec.Body)
	}
}

// The owner bytes a redeem gives go one with its seal key and are 32 bytes:
// a key without them, or bytes that are not, are refused before anything is
// sealed, and the invite is kept; bytes that are are kept beside the key, so the organisation's archives
// carry them and the owner's words alone find the key.
func TestARedeemsOwnerBytesAreCheckedBeforeAnythingIsSealed(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 31)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
	sealKey := backup.EncodeB64(bytes.Repeat([]byte{9}, backup.X25519KeyLen))
	withBytes := func(ownerBytes string) map[string]interface{} {
		return signedRedeem(t, SignerAcceptance{
			InviteToken: "tok-a", PairwiseAID: owner.aid, PublicKey: owner.key, OwnerKeys: testOwnerKeys(),
			Name: "Sam Founder", VouchSig: "a vouch the founding path does not read", VouchPayload: "{}",
			OwnerKEL: owner.kel, BackupSealPublicKeyB64: sealKey, BackupSealOwnerBytesB64: ownerBytes,
		}, func(text []byte) string {
			sig, err := login.SignString(string(text), owner.seed)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		})
	}
	if rec := redeemAt(t, r, "tok-a", withBytes(backup.EncodeB64([]byte{1, 2, 3}))); rec.Code != http.StatusBadRequest {
		t.Fatalf("owner bytes of the wrong length were answered %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)
	if rec := redeemAt(t, r, "tok-a", withBytes("")); rec.Code != http.StatusBadRequest {
		t.Fatalf("a seal key with no owner bytes was answered %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)
	good := backup.EncodeB64(bytes.Repeat([]byte{0x6b}, backup.OwnerBytesLen))
	if rec := redeemAt(t, r, "tok-a", withBytes(good)); rec.Code != http.StatusOK {
		t.Fatalf("a redeem with good owner bytes was refused: %d %s", rec.Code, rec.Body)
	}
	cfg, err := s.backupService().LoadConfig()
	if err != nil || len(cfg.SealToOwnerBytesB64) != 1 || cfg.SealToOwnerBytesB64[0] != good {
		t.Fatalf("the owner bytes were not kept beside the key: %+v %v", cfg, err)
	}
}
